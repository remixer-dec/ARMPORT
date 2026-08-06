from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport.compatibility import instruction_family
from armport.corpus import (
    audit_corpus_manifest,
    build_corpus_report,
    discover_run_directories,
)
from armport.io import write_json


class MilestoneNTests(unittest.TestCase):
    def test_expanded_paired_corpus_is_labeled_hash_bound_and_local_only(
        self,
    ) -> None:
        manifest = (
            Path(__file__).parents[1] / "samples" / "corpus-manifest.json"
        )
        if not manifest.is_file():
            self.skipTest("expanded paired corpus is not present")

        report = audit_corpus_manifest(manifest)

        self.assertEqual(report["status"], "audited")
        self.assertEqual(report["counts"]["pairs"], 24)
        self.assertEqual(report["rights"]["permitted_use"], "local_compatibility_testing")
        self.assertEqual(report["rights"]["redistribution_permission"], "not_asserted")
        self.assertIn("real_thread_local_storage_sample", report["declared_gaps"])
        self.assertTrue(report["paired_target_is_corroboration_not_translation_truth"])
        self.assertTrue(
            all(
                entry["source"]["elf"]["machine"] == "EM_ARM"
                and entry["target_reference"]["elf"]["machine"] == "EM_AARCH64"
                and len(entry["source"]["sha256"]) == 64
                and len(entry["target_reference"]["sha256"]) == 64
                for entry in report["entries"]
            )
        )

    def test_instruction_family_classification_is_stable_and_broad(self) -> None:
        self.assertEqual(instruction_family("adds.w"), "arithmetic")
        self.assertEqual(instruction_family("vld1.8"), "simd_or_floating_point")
        self.assertEqual(instruction_family("ldrex"), "atomic")
        self.assertEqual(instruction_family("tbb"), "control_flow")
        self.assertEqual(instruction_family("svc"), "system")

    def test_corpus_report_aggregates_dimensions_and_compares_routes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = root / "first"
            second = root / "nested" / "second"
            _write_run(
                first,
                route=["rules", "llm"],
                engine_counts={"rules": 2, "llm": 1},
                duration_ms=20.0,
                cost=0.25,
                output_size=120,
                validation=(3, "linked_and_audited"),
            )
            _write_run(
                second,
                route=["llm", "edge"],
                engine_counts={"llm": 2, "edge": 1},
                duration_ms=30.0,
                cost=0.5,
                output_size=100,
                validation=(5, "behavior_compared"),
            )

            directories = discover_run_directories([root])
            report = build_corpus_report(directories)

        self.assertEqual(directories, [first, second])
        self.assertEqual(report["counts"]["runs"], 2)
        self.assertEqual(report["counts"]["unique_inputs"], 1)
        dimensions = report["dimensions"]
        self.assertEqual(dimensions["source_abi"], {"armeabi-v7a": 2})
        self.assertEqual(dimensions["target_profile"], {"profile-1": 2})
        self.assertEqual(dimensions["engine"]["llm"]["verified"], 3)
        self.assertEqual(
            dimensions["instruction_family"]["arithmetic"]["source_instructions"],
            8,
        )
        self.assertEqual(len(report["routing_comparisons"]), 1)
        comparison = report["routing_comparisons"][0]
        first_id = next(
            item["run_id"] for item in report["runs"] if item["path"].endswith("first")
        )
        second_id = next(
            item["run_id"] for item in report["runs"] if item["path"].endswith("second")
        )
        self.assertEqual(comparison["leaders"]["shortest_duration"], [first_id])
        self.assertEqual(comparison["leaders"]["smallest_output"], [second_id])
        self.assertEqual(
            comparison["leaders"]["highest_validation_level"], [second_id]
        )
        mix = report["method_mix_70_29_1"]
        self.assertEqual(
            mix["verified_source_instructions"],
            {"rules": 2, "llm": 3, "edge": 1},
        )
        self.assertEqual(mix["actual_percent"]["llm"], 50.0)

    def test_corpus_report_rejects_mismatched_run_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            run = Path(temporary) / "run"
            _write_run(
                run,
                route=["rules"],
                engine_counts={"rules": 1},
                duration_ms=1.0,
                cost=None,
                output_size=10,
                validation=(2, "object_verified"),
            )
            manifest = run / "run-manifest.json"
            value = json.loads(manifest.read_text(encoding="utf-8"))
            value["input"]["sha256"] = "different"
            write_json(manifest, value)

            with self.assertRaisesRegex(ValueError, "mismatched input identities"):
                build_corpus_report([run])


def _write_run(
    root: Path,
    *,
    route: list[str],
    engine_counts: dict[str, int],
    duration_ms: float,
    cost: float | None,
    output_size: int,
    validation: tuple[int, str],
) -> None:
    root.mkdir(parents=True)
    family_engines = {
        engine: {"verified": count} for engine, count in engine_counts.items()
    }
    write_json(
        root / "compatibility-report.json",
        {
            "schema_version": 2,
            "input": {"path": "input.so", "sha256": "same-input"},
            "output": {
                "path": "output.so",
                "sha256": "output-" + "-".join(route),
                "size_bytes": output_size,
            },
            "compatibility_evidence": {
                "source_abi": {"name": "armeabi-v7a", "machine": "EM_ARM"},
                "target_profile": {
                    "configured": True,
                    "profile_id": "profile-1",
                    "triple": "aarch64-linux-android21",
                },
                "validation_level": {
                    "ordinal": validation[0],
                    "name": validation[1],
                },
                "instruction_families": {
                    "arithmetic": {
                        "source_instructions": 4,
                        "coverage_statuses": {
                            "verified": sum(engine_counts.values())
                        },
                        "engines": family_engines,
                    }
                },
                "failure_reasons": {
                    "module_blockers": {},
                    "pipeline": {},
                    "engine_declines": {"RULE_NEAR_MISS": 1},
                },
            },
            "validation_ladder": {
                "level_1_loader": "passed" if validation[0] >= 4 else "not_run",
                "level_2_3_differential_exported_paths": (
                    "passed" if validation[0] >= 5 else "not_run"
                ),
                "level_4_application_integration": "not_run",
            },
            "release_ready": False,
        },
    )
    write_json(
        root / "run-manifest.json",
        {
            "schema_version": 1,
            "input": {"path": "input.so", "sha256": "same-input"},
            "configuration": {
                "effective_digest": "config-" + "-".join(route),
                "translation_route": route,
            },
            "total_duration_ms": duration_ms,
        },
    )
    write_json(
        root / "engine-summary.json",
        {
            "schema_version": 1,
            "session": {
                "engines": {
                    route[0]: {
                        **({"reported_cost_total": cost} if cost is not None else {})
                    }
                }
            },
        },
    )


if __name__ == "__main__":
    unittest.main()
