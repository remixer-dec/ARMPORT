from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from armport.io import read_json, stable_digest, write_gzip_jsonl, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_regression_corpus import (
    MprojRegressionSuite,
    MprojRegressionSuiteCohort,
    validate_mproj_regression_suite,
)
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
)
from tools.mproj_unit_campaign_run import _run_regression_suite


_LIVE_STATE = (
    "bounded_memory",
    "cpsr",
    "fpscr",
    "guest_stack",
    "r0-r14",
    "thread_state",
    "vector_image",
)


def _proof(**values):
    return {**values, "proof_digest": stable_digest(values)}


def _unit(*, source_pcs: tuple[int, ...]) -> MprojVerificationUnit:
    entry_key = MprojDispatchKey(source_pcs[0], MprojIsaState.ARM, 0)
    entries = tuple(
        MprojCutpoint.create(
            side=side,
            kind=MprojCutpointKind.UNIT_ENTRY,
            key=entry_key,
            live_state=_LIVE_STATE,
            cache_code_offset=0 if side is MprojCutpointSide.CACHE else None,
        )
        for side in (MprojCutpointSide.CACHE, MprojCutpointSide.SOURCE)
    )
    edge_id = stable_digest({"source_pcs": source_pcs})
    exit_key = MprojDispatchKey(source_pcs[-1] + 4, MprojIsaState.ARM, 0)
    cache_exit = MprojCutpoint.create(
        side=MprojCutpointSide.CACHE,
        kind=MprojCutpointKind.FRAGMENT_EXIT,
        key=exit_key,
        live_state=_LIVE_STATE,
        edge_id=edge_id,
        cache_code_offset=4,
    )
    source_exit = MprojCutpoint.create(
        side=MprojCutpointSide.SOURCE,
        kind=MprojCutpointKind.FRAGMENT_EXIT,
        key=exit_key,
        live_state=_LIVE_STATE,
        edge_id=edge_id,
    )
    paired = MprojPairedExit.create(
        exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
        cache_cutpoint=cache_exit,
        source_cutpoints=(source_exit,),
    )
    return MprojVerificationUnit.create(
        cache_sha256="a" * 64,
        source_sha256="b" * 64,
        runtime_sha256="c" * 64,
        binding_profile_id="d" * 64,
        owner_record_id="e" * 64,
        owner_fragment_index=0,
        cache_start=0,
        cache_end=4,
        source_instructions=tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in source_pcs
        ),
        entry_cutpoints=entries,
        paired_exits=(paired,),
        live_in=_LIVE_STATE,
        normalized_effects=({"kind": "fixture"},),
        dominance_proof=_proof(
            entry_dominates_all_source_pcs=True,
            exits_postdominate_credited_paths=True,
            sibling_units_disjoint_by_predicate=True,
        ),
        pairing_proof=_proof(
            method="guest_pc_metadata_and_normalized_effects",
            candidate_pairs=1,
            address_proximity_only=False,
        ),
    )


def _evidence(
    unit: MprojVerificationUnit,
    *,
    campaign_id: str,
) -> MprojVerificationUnitEvidence:
    mutations = {
        name: stable_digest({"mutation": name, "unit": unit.unit_id})
        for name in (
            "cutpoint",
            "source_pc_set",
            "live_in",
            "dominance",
            "comparator",
        )
    }
    return MprojVerificationUnitEvidence.create(
        campaign_id=campaign_id,
        backend_id="9" * 64,
        differential_contract_id="8" * 64,
        exit_automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
        unit_id=unit.unit_id,
        passing_witness_ids=(stable_digest({"witness": unit.unit_id}),),
        satisfied_obligation_ids=unit.required_obligation_ids,
        negative_mutation_ids=mutations,
        claimed_promoted=True,
    )


class MprojRegressionSuiteTests(unittest.TestCase):
    def test_builder_partitions_overlapping_historical_campaigns(self) -> None:
        first = _unit(source_pcs=(0x1000,))
        second = _unit(source_pcs=(0x2000, 0x2004))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            units = root / "accepted-units.jsonl.gz"
            evidence = root / "accepted-evidence.jsonl.gz"
            anchors = root / "anchors.jsonl.gz"
            output = root / "suite"
            write_gzip_jsonl(
                units,
                [
                    unit.as_record()
                    for unit in sorted(
                        (first, second),
                        key=lambda item: item.unit_id,
                    )
                ],
            )
            write_gzip_jsonl(
                evidence,
                [
                    _evidence(first, campaign_id="1" * 64).as_record(),
                    _evidence(second, campaign_id="2" * 64).as_record(),
                ],
            )
            write_gzip_jsonl(anchors, [])
            environment = dict(os.environ)
            environment["PYTHONPATH"] = "src"
            completed = subprocess.run(
                [
                    sys.executable,
                    "tools/mproj_accepted_regression_corpus.py",
                    str(units),
                    str(evidence),
                    "--anchors",
                    str(anchors),
                    "--output",
                    str(output),
                    "--expected-exact-pcs",
                    "3",
                    "--required-cohort-shape",
                    "1:2",
                ],
                cwd=Path(__file__).resolve().parents[1],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            suite = validate_mproj_regression_suite(
                output / "suite-manifest.json"
            )
            self.assertEqual(len(suite.cohorts), 2)
            self.assertEqual(suite.units, 2)
            self.assertEqual(suite.exact_pcs, 3)

            exact_path = suite.cohorts[1].exact_pcs_path
            write_gzip_jsonl(exact_path, [])
            with self.assertRaises(MprojCacheError):
                validate_mproj_regression_suite(
                    output / "suite-manifest.json"
                )

    def test_suite_runner_requires_every_cohort_at_100_percent(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = root / "suite-manifest.json"
            write_json(manifest, {})
            cohorts = tuple(
                MprojRegressionSuiteCohort(
                    ordinal=ordinal,
                    campaign_id=str(ordinal + 1) * 64,
                    units_path=root / f"units-{ordinal}.jsonl.gz",
                    anchors_path=root / f"anchors-{ordinal}.jsonl.gz",
                    exact_pcs_path=root / f"pcs-{ordinal}.jsonl.gz",
                    units=ordinal + 1,
                    anchors=0,
                    source_instruction_occurrences=ordinal + 2,
                    exact_pcs=ordinal + 2,
                )
                for ordinal in range(2)
            )
            suite = MprojRegressionSuite(
                manifest_path=manifest,
                suite_id="f" * 64,
                cohorts=cohorts,
                units=3,
                anchors=0,
                source_instruction_occurrences=5,
                exact_pcs=3,
                historical_backend_identities=1,
                required_current_backend_percent=100.0,
            )
            args = SimpleNamespace(
                source=root / "source.so",
                cache=root / "cache.bin",
                runtime=root / "runtime.so",
                output=root / "run",
                shard_count=2,
                workers=1,
                instruction_limit=12_345,
            )

            def fake_run(command, *, log, stderr):
                self.assertEqual(
                    command[command.index("--instruction-limit") + 1],
                    str(args.instruction_limit),
                )
                output = Path(command[command.index("--output") + 1])
                ordinal = int(output.name.rsplit("-", 1)[1])
                cohort = cohorts[ordinal]
                output.mkdir(parents=True, exist_ok=True)
                write_json(
                    output / "campaign-state.json",
                    {
                        "status": "passed",
                        "units": cohort.units,
                        "promoted_units": cohort.units,
                        "exact_pcs": cohort.exact_pcs,
                        "promoted_exact_pcs": cohort.exact_pcs,
                        "forward_percent": 100.0,
                        "backend_id": "7" * 64,
                        "reverse_artifacts_byte_identical": True,
                        "merged_artifacts_byte_identical": True,
                    },
                )

            with patch(
                "tools.mproj_unit_campaign_run._run_command",
                side_effect=fake_run,
            ), patch(
                "tools.mproj_unit_campaign_run.validate_mproj_regression_suite",
                return_value=suite,
            ), patch(
                "tools.mproj_unit_campaign_run.unicorn_backend_manifest",
                return_value={"backend_id": "7" * 64},
            ):
                self.assertEqual(
                    _run_regression_suite(args=args, suite=suite),
                    0,
                )
            state = read_json(args.output / "campaign-state.json")
            self.assertEqual(state["forward_percent"], 100.0)
            self.assertTrue(state["regression_suite_verified"])

    def test_suite_runner_publishes_compact_failure_without_filtering(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            cohort = MprojRegressionSuiteCohort(
                ordinal=0,
                campaign_id="1" * 64,
                units_path=root / "units.jsonl.gz",
                anchors_path=root / "anchors.jsonl.gz",
                exact_pcs_path=root / "pcs.jsonl.gz",
                units=4,
                anchors=0,
                source_instruction_occurrences=8,
                exact_pcs=8,
            )
            suite = MprojRegressionSuite(
                manifest_path=root / "suite-manifest.json",
                suite_id="f" * 64,
                cohorts=(cohort,),
                units=4,
                anchors=0,
                source_instruction_occurrences=8,
                exact_pcs=8,
                historical_backend_identities=1,
                required_current_backend_percent=100.0,
            )
            args = SimpleNamespace(
                source=root / "source.so",
                cache=root / "cache.bin",
                runtime=root / "runtime.so",
                output=root / "run",
                shard_count=2,
                workers=1,
                instruction_limit=321,
            )

            def fail_run(command, *, log, stderr):
                self.assertEqual(
                    command[command.index("--instruction-limit") + 1],
                    str(args.instruction_limit),
                )
                output = Path(command[command.index("--output") + 1])
                merged = output / "forward" / "merged"
                merged.mkdir(parents=True)
                write_json(
                    output / "campaign-state.json",
                    {
                        "status": "failed_forward_gate",
                        "promoted_exact_pcs": 6,
                        "exact_pcs": 8,
                        "missing_exact_pcs": 2,
                    },
                )
                write_json(
                    merged / "report.json",
                    {
                        "promotion_reason_counts": {"fault_mismatch": 1},
                        "execution_error_counts": {"cache_fault": 1},
                    },
                )
                raise MprojCacheError("failed")

            with patch(
                "tools.mproj_unit_campaign_run._run_command",
                side_effect=fail_run,
            ), patch(
                "tools.mproj_unit_campaign_run.unicorn_backend_manifest",
                return_value={"backend_id": "7" * 64},
            ):
                with self.assertRaises(MprojCacheError):
                    _run_regression_suite(args=args, suite=suite)
            report = read_json(args.output / "suite-failure-report.json")
            self.assertEqual(report["missing_exact_pcs"], 2)
            self.assertEqual(
                report["promotion_reason_counts"],
                {"fault_mismatch": 1},
            )
            self.assertTrue(report["passing_units_were_not_filtered"])


if __name__ == "__main__":
    unittest.main()
