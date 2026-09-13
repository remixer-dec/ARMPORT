from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.extract import scan_elf
from armport.io import CanonicalJsonlSpool, read_jsonl, stable_digest, write_gzip_jsonl
from armport.mproj_bridge import MprojBindingProfile, MprojCacheError, parse_mproj_cache
from armport.mproj_campaign import (
    MprojGeneratedStateRecipe,
    generate_mproj_state_recipes,
    mproj_state_recipe_from_record,
    materialize_mproj_generated_state,
    merge_mproj_differential_campaigns,
    run_mproj_differential_campaign,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import GUEST_DATA_BASE, MprojUnicornBoundaryRunner
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_fragment_ir import build_mproj_fragment_graph, measure_mproj_source_coverage
from armport.mproj_static_closure import analyze_mproj_static_closure
from armport.mproj_unit_campaign import (
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    assemble_mproj_verification_unit_campaign,
    _witness_body,
)
from armport.mproj_unit_campaign_stream import assemble_mproj_verification_unit_campaign_streaming
from armport.mproj_unit_sharding import plan_mproj_unit_shards
from tools.mproj_differential_campaign import _timed_progress_update
from .helpers import write_arm_elf
from .mproj_support.execution import _VECTOR_PATTERNS_FOR_TEST
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojCampaignContractTests(unittest.TestCase):
    def test_generated_campaign_requires_both_paths_and_replays_deterministically(
        self,
    ) -> None:
        source_code = bytes.fromhex("000050e3010080121eff2fe1")
        cache_code = bytes.fromhex("1f0000714000005400040011c0035fd6")
        recipes = (
            MprojGeneratedStateRecipe(
                0,
                101,
                "test:zero",
                "zero",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
            MprojGeneratedStateRecipe(
                1,
                202,
                "test:one",
                "one",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "conditional.o"
            cache_path = root / "conditional.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            fragment = replace(parsed.fragments[0], code=cache_code)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(cache_code),
                code_image_size=4 + len(cache_code),
                code=bytes(4) + cache_code,
                code_image=bytes(4) + cache_code,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )

            progress = []
            first = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
                progress_callback=progress.append,
            )
            second = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
            )
            incomplete = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes[:1],
            )
            merged = merge_mproj_differential_campaigns(
                ((first.report, first.promotions),)
            )
            packets, rejected = scan_elf(source)
            coverage, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                e3_campaign_report=merged.report,
                e3_promotion_records=merged.promotions,
            )
            stale_body = {
                **{
                    key: value
                    for key, value in first.report.items()
                    if key != "report_id"
                },
                "backend_id": "e" * 64,
            }
            stale_report = {
                **stale_body,
                "report_id": stable_digest(stale_body),
            }
            with self.assertRaisesRegex(MprojCacheError, "campaign|stale"):
                measure_mproj_source_coverage(
                    cache=cache,
                    source_path=source,
                    graph_report=graph.report,
                    graph_records=(item.as_record() for item in graph.records),
                    packets=packets,
                    static_closure_report=closure.report,
                    static_closure_records=(
                        item.as_record() for item in closure.decisions
                    ),
                    e3_campaign_report=stale_report,
                    e3_promotion_records=first.promotions,
                )
            stale_planning_body = {
                **{
                    key: value
                    for key, value in first.report.items()
                    if key != "report_id"
                },
                "fault_scenario_planning_failures": [
                    {
                        "record_index": 0,
                        "decision_id": "0" * 64,
                        "reason": "mutated planning result",
                    }
                ],
            }
            stale_planning_report = {
                **stale_planning_body,
                "report_id": stable_digest(stale_planning_body),
            }
            with self.assertRaisesRegex(MprojCacheError, "campaign contract"):
                measure_mproj_source_coverage(
                    cache=cache,
                    source_path=source,
                    graph_report=graph.report,
                    graph_records=(item.as_record() for item in graph.records),
                    packets=packets,
                    static_closure_report=closure.report,
                    static_closure_records=(
                        item.as_record() for item in closure.decisions
                    ),
                    e3_campaign_report=stale_planning_report,
                    e3_promotion_records=first.promotions,
                )

        promotion = first.promotions[0]
        self.assertTrue(promotion["promoted"])
        self.assertEqual(len(promotion["required_outcome_ids"]), 2)
        self.assertEqual(
            promotion["required_outcome_ids"], promotion["visited_outcome_ids"]
        )
        self.assertTrue(promotion["mutation_proof"]["all_mutations_detected"])
        self.assertEqual(rejected, [])
        self.assertEqual(
            coverage["certainty_cumulative"]["E3_or_stronger_instructions"],
            coverage["denominator"]["instructions"],
        )
        self.assertEqual(
            coverage["exact_instruction_status"]["E3"],
            coverage["denominator"]["instructions"],
        )
        self.assertFalse(incomplete.promotions[0]["promoted"])
        self.assertEqual(
            incomplete.promotions[0]["reason_code"],
            "MPROJ_E3_REQUIRED_PATH_OUTCOME_UNVISITED",
        )
        self.assertEqual(first.report, second.report)
        self.assertEqual(progress[0]["actual_percent"], 0.0)
        self.assertEqual(progress[0]["phase"], "planning_fault_scenarios")
        self.assertEqual(progress[-1]["actual_percent"], 100.0)
        self.assertEqual(progress[-1]["phase"], "finalizing")
        self.assertEqual(progress[-1]["completed_fragment_records"], 1)
        self.assertEqual(first.cases, second.cases)
        self.assertEqual(first.observations, second.observations)
        self.assertEqual(first.results, second.results)
        self.assertEqual(merged.report["shard_campaigns"], 1)
        self.assertEqual(merged.report["e3_fragment_records"], 1)
        with self.assertRaisesRegex(MprojCacheError, "duplicate"):
            merge_mproj_differential_campaigns(
                (
                    (first.report, first.promotions),
                    (first.report, first.promotions),
                )
            )
        self.assertEqual(
            mproj_state_recipe_from_record(recipes[0].as_record()), recipes[0]
        )
        stale = {**recipes[0].as_record(), "seed": 303}
        with self.assertRaisesRegex(MprojCacheError, "stale"):
            mproj_state_recipe_from_record(stale)
        generated = generate_mproj_state_recipes(9)
        by_family = {item.family: item for item in generated}
        self.assertEqual({item.nzcv for item in generated}, set(range(16)))
        self.assertTrue(
            _VECTOR_PATTERNS_FOR_TEST
            <= {item.vector_pattern for item in generated}
        )
        self.assertEqual(len(generated), len(by_family))
        self.assertTrue(
            {
                "atomic:monitor_success",
                "atomic:monitor_failure",
                "atomic:rmw",
            }
            <= by_family.keys()
        )
        packed = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:packed_high_16_selector_5"],
        )
        self.assertEqual(packed.boundary.gpr_r0_r14[2:4], (0x0010_0000, 5))
        memory = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:bounded_table_byte_9"],
        )
        self.assertEqual(memory.boundary.gpr_r0_r14[1:3], (0, GUEST_DATA_BASE))
        self.assertEqual(memory.memory[0].data[:4], b"\x09" * 4)
        writable = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:writable_global_object"],
        )
        self.assertEqual(
            by_family["path:writable_global_object"].elf_memory_pattern,
            "bss_pointer_roots_to_guest_data",
        )
        self.assertEqual(writable.memory[0].data[0x0BC8], 9)
        self.assertEqual(
            writable.memory[0].data[0xC288:0xC28C],
            (1).to_bytes(4, "little"),
        )

    def test_campaign_progress_emits_every_ten_percent_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "progress.o"
            cache_path = root / "progress.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            native_return = bytes.fromhex("c0035fd6")
            fragments = tuple(
                replace(
                    parsed.fragments[0],
                    bindings_index=index,
                    code_offset_instructions=index + 1,
                    code=native_return,
                )
                for index in range(10)
            )
            image = bytes(4) + native_return * len(fragments)
            cache = replace(
                parsed,
                fragment_hash_slots=tuple(range(len(fragments))),
                fragments=fragments,
                futures=(),
                binding_profiles=tuple(
                    MprojBindingProfile(bytes(raw_profile))
                    for _ in fragments
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            progress = []

            run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=99,
                recipes=generate_mproj_state_recipes(99)[:1],
                fragment_indices=range(10),
                progress_callback=progress.append,
            )

        running = [
            update["actual_percent"]
            for update in progress
            if update["phase"] == "running"
        ]
        self.assertEqual(running, [float(value) for value in range(0, 101, 10)])
        self.assertEqual(progress[-1]["phase"], "finalizing")
        self.assertEqual(progress[-1]["actual_percent"], 100.0)
        self.assertEqual(progress[-1]["completed_fragment_records"], 10)

        timed = _timed_progress_update(
            {
                "phase": "running",
                "completed_fragment_records": 2,
                "total_fragment_records": 10,
                "actual_percent": 20.0,
            },
            elapsed_seconds=104.0,
            phase_elapsed_seconds=4.0,
            phase_start_completed=0,
        )
        self.assertEqual(timed["elapsed_seconds"], 104.0)
        self.assertEqual(timed["phase_elapsed_seconds"], 4.0)
        self.assertEqual(timed["fragments_per_second"], 0.5)
        self.assertEqual(timed["estimated_remaining_seconds"], 16.0)
        complete = _timed_progress_update(
            {
                "phase": "complete",
                "completed_fragment_records": 10,
                "total_fragment_records": 10,
                "actual_percent": 100.0,
            },
            elapsed_seconds=5.0,
            phase_elapsed_seconds=5.0,
            phase_start_completed=0,
        )
        self.assertEqual(complete["estimated_remaining_seconds"], 0.0)

    def test_jsonl_reader_detects_gzip_at_an_extensionless_cache_path(self) -> None:
        records = ({"value": 1}, {"value": 2})
        with tempfile.TemporaryDirectory() as temporary:
            cache_path = Path(temporary) / "opaque-cache-key"
            write_gzip_jsonl(cache_path, records)
            loaded = tuple(read_jsonl(cache_path))
        self.assertEqual(loaded, records)

    def test_external_execution_sort_and_memory_shard_plan_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            records = [
                {"execution_id": f"{value:064x}", "nested": {"value": value}}
                for value in (7, 1, 9, 3, 2)
            ]
            expected = root / "expected.jsonl.gz"
            actual = root / "actual.jsonl.gz"
            ordered = sorted(records, key=lambda item: item["execution_id"])
            write_gzip_jsonl(expected, ordered)
            with CanonicalJsonlSpool(
                directory=root,
                record_key="execution_id",
                chunk_records=2,
            ) as spool:
                for record in records:
                    spool.add(record)
                summary = spool.write(actual)
            plan = plan_mproj_unit_shards(
                ((record["execution_id"], index + 1) for index, record in enumerate(records)),
                available_memory_mib=12_000,
                cpu_count=10,
                runner_rss_mib=1_100,
                reserve_percent=30,
                target_obligations_per_shard=3,
            )
            actual_bytes = actual.read_bytes()
            expected_bytes = expected.read_bytes()

        self.assertEqual(actual_bytes, expected_bytes)
        self.assertEqual(summary["stable_digest"], stable_digest(ordered))
        self.assertEqual(summary["records"], len(records))
        self.assertEqual(plan["recommended_workers"], 5)
        self.assertTrue(plan["worker_count_is_not_identity_input"])
        self.assertEqual(sum(item["units"] for item in plan["shards"]), 5)

    def test_streaming_unit_campaign_is_identity_equivalent(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        automaton = MprojPairedExitAutomaton(unit)
        witness_body = _witness_body(
            unit_id=unit.unit_id,
            automaton_id=automaton.automaton_id,
            execution_id="1" * 64,
            case_id="2" * 64,
            backend_id="3" * 64,
            differential_contract_id="4" * 64,
            differential_result_id="5" * 64,
            paired_exit_result_id="6" * 64,
            matched_paired_exit_id=unit.paired_exits[0].paired_exit_id,
            state_obligation_id=None,
            fault_obligation_id=None,
            recipe_id=None,
            observed_obligation_ids=unit.required_obligation_ids,
            passed=True,
            reason_code="MPROJ_UNIT_WITNESS_MATCH",
        )
        witness = MprojVerificationUnitWitness.from_record(
            {**witness_body, "witness_id": stable_digest(witness_body)}
        )
        mutations = []
        for mutation_class in (
            "cutpoint",
            "source_pc_set",
            "live_in",
            "dominance",
            "comparator",
        ):
            body = {
                "mutation_class": mutation_class,
                "detected": True,
                "fixture": unit.unit_id,
            }
            mutations.append({**body, "mutation_id": stable_digest(body)})
        proof = MprojVerificationUnitMutationProof.create(
            unit_id=unit.unit_id,
            witness_id=witness.witness_id,
            mutations=mutations,
        )
        legacy = assemble_mproj_verification_unit_campaign(
            units=(unit,),
            witnesses=(witness,),
            mutation_proofs=(proof,),
            cache_sha256=unit.cache_sha256,
            source_sha256=unit.source_sha256,
            runtime_sha256=unit.runtime_sha256,
            backend_id=witness.backend_id,
            differential_contract_id=witness.differential_contract_id,
        )
        with tempfile.TemporaryDirectory() as temporary:
            evidence_path = Path(temporary) / "evidence.jsonl"
            report = assemble_mproj_verification_unit_campaign_streaming(
                units=(unit.as_record(),),
                witnesses=(witness.as_record(),),
                mutation_proofs=(proof.as_record(),),
                execution_errors=(),
                evidence_path=evidence_path,
                cache_sha256=unit.cache_sha256,
                source_sha256=unit.source_sha256,
                runtime_sha256=unit.runtime_sha256,
                backend_id=witness.backend_id,
                differential_contract_id=witness.differential_contract_id,
            )
            streamed_evidence = tuple(read_jsonl(evidence_path))

        self.assertEqual(report, legacy.report)
        self.assertEqual(
            streamed_evidence,
            tuple(item.as_record() for item in legacy.evidence),
        )


if __name__ == "__main__":
    unittest.main()
