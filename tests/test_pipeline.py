from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
import shutil
from pathlib import Path
from typing import Any
from unittest.mock import patch

from armport.pipeline import RunOptions, run_pipeline
from armport.provider import ModelProvider
from armport.io import sha256_file, stable_digest, write_json
from armport.analyze import analyze_functions
from armport.extract import scan_elf
from armport.layout import validate_and_freeze_layouts
from armport.translate import translate_functions

from .helpers import packet, write_arm_elf


class _AddOneProvider(ModelProvider):
    def __init__(self) -> None:
        self.tasks: list[str] = []
        self.requests: list[dict[str, Any]] = []

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.tasks.append(request["task"])
        self.requests.append(request)
        if request["task"] != "translate_function":
            raise AssertionError(f"unexpected task {request['task']}")
        return {
            "status": "translated",
            "analysis": {
                "function_kind": "scalar_arithmetic",
                "argument_roles": {"r0": "signed_integer"},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": """
.text
.p2align 2
.global add_one
.hidden add_one
.type add_one, %function
add_one:
    add w0, w0, #1
    ret
.size add_one, .-add_one
""",
            "model_metadata": {"fixture": True},
        }


class PipelineTests(unittest.TestCase):
    def test_w50_omitted_and_explicit_compat32_keep_legacy_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            write_arm_elf(source)

            def run(profile: str | None, name: str) -> dict[str, Any]:
                return run_pipeline(
                    RunOptions(
                        input_elf=source,
                        output_dir=root / name,
                        provider=_AddOneProvider(),
                        address_profile=profile,
                        assembler_command="aarch64-linux-gnu-as",
                        linker_command="aarch64-linux-gnu-ld",
                        allow_non_android_toolchain=True,
                    )
                )

            omitted = run(None, "omitted")
            explicit = run("compat32", "explicit")

            self.assertEqual(omitted["status"], "linked")
            self.assertEqual(explicit["status"], "linked")
            self.assertEqual(omitted["counts"], explicit["counts"])
            self.assertEqual(omitted["release_gates"], explicit["release_gates"])
            self.assertEqual(
                omitted["translation"]["counts"],
                explicit["translation"]["counts"],
            )
            self.assertEqual(
                omitted["compatibility"], explicit["compatibility"]
            )

            omitted_plan = json.loads(
                Path(omitted["artifacts"]["translation_plan"]).read_text(
                    encoding="utf-8"
                )
            )
            explicit_plan = json.loads(
                Path(explicit["artifacts"]["translation_plan"]).read_text(
                    encoding="utf-8"
                )
            )
            omitted_function_plan = omitted_plan["functions"][0]
            explicit_function_plan = explicit_plan["functions"][0]
            self.assertEqual(omitted_function_plan["schema_version"], 2)
            self.assertNotIn("address_profile", omitted_function_plan)
            self.assertEqual(explicit_function_plan["schema_version"], 3)
            self.assertEqual(explicit_function_plan["address_profile"], "compat32")

            omitted_coverage = [
                json.loads(line)
                for line in Path(omitted["artifacts"]["translation_coverage"])
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            explicit_coverage = [
                json.loads(line)
                for line in Path(explicit["artifacts"]["translation_coverage"])
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            coverage_fields = (
                "function_id",
                "source_offset",
                "source_size",
                "mnemonic",
                "status",
                "engine",
                "rule_id",
            )
            self.assertEqual(
                [
                    tuple(item.get(field) for field in coverage_fields)
                    for item in omitted_coverage
                ],
                [
                    tuple(item.get(field) for field in coverage_fields)
                    for item in explicit_coverage
                ],
            )
            self.assertEqual(
                Path(omitted["output_library"]).read_bytes(),
                Path(explicit["output_library"]).read_bytes(),
            )

    def test_w50_compat32_needs_no_remote_optional_or_wide_components(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)

            with (
                patch(
                    "armport.pipeline.prepare_mproj_bridge",
                    side_effect=AssertionError("Mproj must stay out of compat32 rules"),
                ) as mproj,
                patch(
                    "armport.pipeline.run_mproj_pretranslator",
                    side_effect=AssertionError(
                        "Mproj pretranslation must stay out of compat32 rules"
                    ),
                ) as mproj_pretranslator,
                patch(
                    "armport.pipeline._build_wide_runtime",
                    side_effect=AssertionError(
                        "wide runtime must stay out of compat32 rules"
                    ),
                ) as wide_runtime,
            ):
                summary = run_pipeline(
                    RunOptions(
                        input_elf=source,
                        output_dir=output,
                        provider=None,
                        translation_route=["rules"],
                        assembler_command="aarch64-linux-gnu-as",
                        linker_command="aarch64-linux-gnu-ld",
                        allow_non_android_toolchain=True,
                    )
                )

            self.assertEqual(summary["status"], "linked")
            self.assertEqual(summary["wide_runtime"]["status"], "not_applicable")
            self.assertEqual(mproj.call_count, 0)
            self.assertEqual(mproj_pretranslator.call_count, 0)
            self.assertEqual(wide_runtime.call_count, 0)
            self.assertFalse((output / "wide-data-plan.json").exists())
            self.assertFalse((output / "wide-runtime.o").exists())
            self.assertFalse((output / "wide-capability-report.json").exists())
            self.assertFalse((output / "mproj-import.json").exists())
            self.assertFalse((output / "mproj-isa-state.json").exists())

    def test_w50_importing_compat_pipeline_does_not_load_wide_only_modules(
        self,
    ) -> None:
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(
            (Path(__file__).parents[1] / "src").resolve()
        )
        script = (
            "import sys; import armport.pipeline; "
            "blocked=sorted(set(sys.modules) & {"
            "'armport.wide_runtime','armport.wide_data',"
            "'armport.wide_verification','armport.rule_wide'}); "
            "print(','.join(blocked) if blocked else 'none'); "
            "raise SystemExit(1 if blocked else 0)"
        )
        completed = subprocess.run(
            ["python3", "-c", script],
            text=True,
            capture_output=True,
            check=False,
            timeout=30,
            env=environment,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout.strip(), "none")

    def test_w30_wide_pipeline_builds_audits_and_links_runtime_object(self) -> None:
        arm_as = shutil.which("arm-linux-gnueabihf-as")
        arm_ld = shutil.which("arm-linux-gnueabihf-ld")
        if not arm_as or not arm_ld or not shutil.which("aarch64-linux-gnu-gcc"):
            self.skipTest("ARM/AArch64 GNU tools are required")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "wide.S"
            source_object = root / "wide.o"
            source_elf = root / "libwide.so"
            prototypes_path = root / "prototypes.json"
            layouts_path = root / "layouts.json"
            output = root / "out"
            source.write_text(
                ".syntax unified\n.arm\n.text\n"
                ".global make_record\n.type make_record,%function\n"
                "make_record:\nmov r0,#8\nbl malloc\nbx lr\n"
                ".size make_record,.-make_record\n"
                ".global read_field\n.type read_field,%function\n"
                "read_field:\nbl make_record\nldr r0,[r0,#4]\nbx lr\n"
                ".size read_field,.-read_field\n"
                '.section .note.GNU-stack,"",%progbits\n',
                encoding="utf-8",
            )
            subprocess.run(
                [arm_as, "-o", source_object, source],
                check=True, capture_output=True, text=True,
            )
            subprocess.run(
                [arm_ld, "-shared", "-z", "noexecstack", "-o", source_elf,
                 source_object],
                check=True, capture_output=True, text=True,
            )
            prototypes = {"functions": {
                "make_record": {
                    "arguments": [], "arguments_complete": True,
                    "return_role": "pointer", "provenance": "user_prototype",
                },
                "read_field": {
                    "arguments": [], "arguments_complete": True,
                    "return_role": "pointer", "provenance": "user_prototype",
                },
                "malloc": {
                    "arguments": [{"role": "size"}], "arguments_complete": True,
                    "return_role": "pointer", "provenance": "user_prototype",
                },
            }}
            write_json(prototypes_path, prototypes)
            packets, rejected = scan_elf(source_elf)
            self.assertEqual(rejected, [])
            functions, _, candidates = analyze_functions(
                packets, prototypes=prototypes, address_profile="wide_data64",
            )
            sources = candidates["object_candidates"]
            allocation = next(item for item in sources if item["allocation_sites"])
            record_sources = [
                item["candidate_id"] for item in sources
                if item["cluster_id"] == allocation["cluster_id"]
            ]
            opaque_sources = [
                item["candidate_id"] for item in sources
                if item["cluster_id"] != allocation["cluster_id"]
            ]
            ledger = validate_and_freeze_layouts({
                "ledger_version": 3,
                "selected_families": ["record", "opaque"],
                "object_families": [
                    {
                        "object_family": "record",
                        "source_candidates": record_sources,
                        "outcome": "wide_data64",
                        "armv7_size": 8, "aarch64_size": 16,
                        "armv7_alignment": 4, "aarch64_alignment": 8,
                        "fields": [{
                            "armv7_offset": 4, "aarch64_offset": 8,
                            "role": "pointer", "confidence": 1.0,
                        }],
                        "allocation_facts": [{
                            "site_id": allocation["allocation_sites"][0]["site_id"],
                            "aarch64_size": 16,
                        }],
                    },
                    {
                        "object_family": "opaque",
                        "source_candidates": opaque_sources,
                        "outcome": "opaque",
                        "armv7_size": 4, "aarch64_size": 4,
                        "armv7_alignment": 4, "aarch64_alignment": 4,
                        "fields": [],
                    },
                ],
                "unresolved_candidates": [],
            }, candidates)
            write_json(layouts_path, ledger)

            summary = run_pipeline(RunOptions(
                input_elf=source_elf,
                output_dir=output,
                provider=None,
                prototypes_path=prototypes_path,
                approved_layouts_path=layouts_path,
                translation_route=["rules"],
                address_profile="wide_data64",
                assembler_command="aarch64-linux-gnu-as",
                runtime_compiler_command="aarch64-linux-gnu-gcc",
                linker_command="aarch64-linux-gnu-ld",
                allow_non_android_toolchain=True,
            ))

            runtime_report = json.loads(
                Path(summary["artifacts"]["wide_runtime_report"]).read_text(
                    encoding="utf-8"
                )
            )
            capability_report = json.loads(
                Path(summary["artifacts"]["wide_capability_report"]).read_text(
                    encoding="utf-8"
                )
            )
            failure_text = Path(summary["artifacts"]["failures"]).read_text(
                encoding="utf-8"
            )
            self.assertEqual(summary["status"], "linked", failure_text)
            audit = json.loads(
                Path(summary["artifacts"]["elf_audit"]).read_text(encoding="utf-8")
            )
            self.assertEqual(runtime_report["status"], "passed")
            self.assertEqual(runtime_report["object_audit"]["status"], "passed")
            self.assertEqual(audit["runtime_contract"]["status"], "passed")
            self.assertTrue(summary["release_gates"]["wide_runtime"])
            self.assertEqual(summary["wide_capability"]["status"], "NOT_SUPPLIED")
            self.assertEqual(
                capability_report["reason_code"],
                "WIDE_QUALIFICATION_EVIDENCE_UNAVAILABLE",
            )
            self.assertEqual(
                capability_report["selection"]["address_profile"],
                "wide_data64",
            )
            self.assertEqual(capability_report["selection"]["producer"], "rules")

    def test_function_shards_are_worker_invariant_and_resume_one_missing_shard(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            write_arm_elf(source)

            def run(output: Path, jobs: int) -> dict[str, Any]:
                return run_pipeline(
                    RunOptions(
                        input_elf=source,
                        output_dir=output,
                        provider=None,
                        translation_route=["rules"],
                        jobs=jobs,
                        assembler_command="aarch64-linux-gnu-as",
                        linker_command="aarch64-linux-gnu-ld",
                        allow_non_android_toolchain=True,
                        allow_partial=True,
                    )
                )

            one = root / "one-worker"
            four = root / "four-workers"
            one_summary = run(one, 1)
            four_summary = run(four, 4)

            for artifact in (
                "functions",
                "entry_evidence",
                "executable_ownership",
                "translation_plan",
                "translation_coverage",
                "function_shards",
            ):
                self.assertEqual(
                    sha256_file(Path(one_summary["artifacts"][artifact])),
                    sha256_file(Path(four_summary["artifacts"][artifact])),
                    artifact,
                )
            self.assertEqual(
                stable_digest(one_summary["module_eligibility"]["blockers"]),
                stable_digest(four_summary["module_eligibility"]["blockers"]),
            )
            shard_summary = json.loads(
                (one / "function-shards.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                [item["stage"] for item in shard_summary["stages"]],
                ["analysis", "scan", "translation"],
            )
            self.assertTrue(shard_summary["worker_count_is_not_identity_input"])

            interrupted = one / "function-shards/scan/shard-03.checkpoint.json"
            interrupted.unlink()
            resumed = run(one, 1)
            scalability = json.loads(
                Path(resumed["artifacts"]["pipeline_scalability"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(scalability["cache_reuse"]["scan_reused"])
            self.assertTrue(scalability["cache_reuse"]["analysis_reused"])
            self.assertEqual(
                scalability["cache_reuse"]["function_shards"]["scan"],
                {"rebuilt": 1, "reused": 15},
            )
            self.assertEqual(
                scalability["cache_reuse"]["function_shards"]["analysis"],
                {"rebuilt": 0, "reused": 16},
            )

    def test_analysis_checkpoint_is_hash_bound_and_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            common = {
                "input_elf": source,
                "output_dir": output,
                "assembler_command": "aarch64-linux-gnu-as",
                "linker_command": "aarch64-linux-gnu-ld",
                "allow_non_android_toolchain": True,
            }
            run_pipeline(RunOptions(provider=_AddOneProvider(), **common))
            events: list[tuple[str, dict[str, Any]]] = []

            summary = run_pipeline(
                RunOptions(provider=_AddOneProvider(), **common),
                progress=lambda stage, detail: events.append((stage, detail)),
            )

            analyze_event = next(
                detail for stage, detail in events if stage == "analyze"
            )
            self.assertTrue(analyze_event["cached"])
            checkpoint = json.loads(
                (output / "analysis-checkpoint.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(checkpoint["schema_version"], 1)
            scalability = json.loads(
                Path(summary["artifacts"]["pipeline_scalability"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertTrue(scalability["cache_reuse"]["analysis_reused"])
            self.assertEqual(
                scalability["cache_reuse"]["analysis_packets_reused"], 1
            )

    def test_translation_cache_changes_when_prototype_context_changes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_packet = packet(
                function_id="sample.so:add_one",
                symbol="add_one",
                calls=["malloc"],
            )
            source_packet["classification"] = {
                "lane": "direct",
                "reasons": [],
                "layout_sensitive": False,
            }
            first = _AddOneProvider()
            second = _AddOneProvider()
            arguments = {
                "packets": [source_packet],
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
            }
            translate_functions(
                provider=first,
                module_context={
                    "known_prototypes": {
                        "malloc": {
                            "arguments": [{"role": "size"}],
                            "return_role": "pointer",
                        }
                    }
                },
                **arguments,
            )
            translate_functions(
                provider=second,
                module_context={
                    "known_prototypes": {
                        "malloc": {
                            "arguments": [{"role": "unsigned_integer"}],
                            "return_role": "unsigned_integer",
                        }
                    }
                },
                **arguments,
            )

            self.assertEqual(first.tasks, ["translate_function"])
            self.assertEqual(second.tasks, ["translate_function"])

    def test_scan_cache_does_not_reuse_a_different_input_identity(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first_input = root / "first.o"
            second_input = root / "second.o"
            output = root / "out"
            write_arm_elf(first_input)
            shutil.copy2(first_input, second_input)
            first = _AddOneProvider()
            second = _AddOneProvider()
            common = {
                "output_dir": output,
                "assembler_command": "aarch64-linux-gnu-as",
                "linker_command": "aarch64-linux-gnu-ld",
                "allow_non_android_toolchain": True,
            }

            run_pipeline(
                RunOptions(
                    input_elf=first_input,
                    provider=first,
                    **common,
                )
            )
            summary = run_pipeline(
                RunOptions(
                    input_elf=second_input,
                    provider=second,
                    **common,
                )
            )

            self.assertEqual(second.tasks, ["translate_function"])
            self.assertIn("second.o:", next(
                line
                for line in (output / "functions.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
                if line
            ))
            self.assertTrue(str(summary["output_library"]).endswith(
                "second_arm64.so"
            ))

    def test_scan_cache_does_not_cross_runtime_identities(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            common = {
                "input_elf": source,
                "output_dir": output,
                "provider": _AddOneProvider(),
                "assembler_command": "aarch64-linux-gnu-as",
                "linker_command": "aarch64-linux-gnu-ld",
                "allow_non_android_toolchain": True,
            }
            identities = [
                {"identity_id": value, "dependencies": {}}
                for value in ("a" * 64, "b" * 64)
            ]

            with patch(
                "armport.pipeline.build_runtime_identity", side_effect=identities
            ):
                run_pipeline(RunOptions(**common))
                events: list[tuple[str, dict[str, Any]]] = []
                run_pipeline(
                    RunOptions(**common),
                    progress=lambda stage, detail: events.append((stage, detail)),
                )

            scan = next(detail for stage, detail in events if stage == "scan")
            analyze = next(detail for stage, detail in events if stage == "analyze")
            self.assertFalse(scan["cached"])
            self.assertFalse(analyze["cached"])

    def test_one_command_pipeline_scans_translates_verifies_and_links(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            provider = _AddOneProvider()

            summary = run_pipeline(
                RunOptions(
                    input_elf=source,
                    output_dir=output,
                    provider=provider,
                    assembler_command="aarch64-linux-gnu-as",
                    linker_command="aarch64-linux-gnu-ld",
                    allow_non_android_toolchain=True,
                )
            )

            self.assertEqual(summary["status"], "linked")
            self.assertEqual(summary["counts"]["extracted"], 1)
            self.assertEqual(summary["counts"]["failures"], 0)
            self.assertEqual(provider.tasks, ["translate_function"])
            self.assertEqual(
                provider.requests[0]["function_plan"]["plan_id"].split("-", 1)[0],
                "plan",
            )
            self.assertEqual(
                provider.requests[0]["region"]["kind"], "full_function"
            )
            self.assertEqual(
                summary["module_eligibility"]["status"], "eligible_native"
            )
            self.assertTrue(
                Path(summary["artifacts"]["module_inventory"]).is_file()
            )
            self.assertFalse(summary["pre_release"])
            self.assertTrue(
                summary["release_gates"]["post_link_elf_audit"]
            )
            self.assertTrue(
                summary["release_gates"]["object_verification"]
            )
            self.assertTrue(
                summary["release_gates"]["module_reconstruction"]
            )
            self.assertEqual(summary["translation"]["route"], ["llm"])
            self.assertEqual(
                summary["translation"]["counts"][
                    "verified_source_instructions"
                ],
                2,
            )
            for artifact in (
                "functions_index",
                "entry_evidence",
                "executable_ownership",
                "analyzed_functions_index",
                "translation_plan",
                "translation_coverage",
                "translation_events",
                "engine_summary",
                "pipeline_scalability",
            ):
                self.assertTrue(Path(summary["artifacts"][artifact]).is_file())
            entry_evidence = [
                json.loads(line)
                for line in Path(summary["artifacts"]["entry_evidence"])
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(len(entry_evidence), 1)
            self.assertEqual(entry_evidence[0]["status"], "accepted")
            self.assertEqual(
                entry_evidence[0]["identity"]["seeds"][0]["confidence"],
                "exact_symbol_table_entry",
            )
            scalability = json.loads(
                Path(summary["artifacts"]["pipeline_scalability"]).read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(scalability["schema_version"], 1)
            self.assertEqual(
                scalability["packet_stores"]["extracted"]["packet_count"], 1
            )
            self.assertEqual(
                scalability["packet_stores"]["analyzed"]["access"],
                "lazy_indexed_jsonl",
            )
            self.assertGreater(
                scalability["resources"]["process_peak_rss_bytes"], 0
            )
            self.assertTrue(
                all("cpu_duration_ms" in item for item in scalability["stages"])
            )
            coverage = [
                json.loads(line)
                for line in Path(summary["artifacts"]["translation_coverage"])
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual({item["status"] for item in coverage}, {"verified"})
            self.assertEqual({item["engine"] for item in coverage}, {"llm"})
            compatibility = json.loads(
                Path(summary["artifacts"]["compatibility"]).read_text(
                    encoding="utf-8"
                )
            )
            evidence = compatibility["compatibility_evidence"]
            self.assertEqual(compatibility["schema_version"], 2)
            self.assertEqual(evidence["source_abi"]["name"], "armeabi-v7a")
            self.assertEqual(evidence["source_abi"]["machine"], "EM_ARM")
            self.assertFalse(evidence["target_profile"]["configured"])
            self.assertEqual(
                evidence["validation_level"]["name"], "linked_and_audited"
            )
            self.assertEqual(
                evidence["instruction_families"]["arithmetic"]["engines"]
                ["llm"]["verified"],
                1,
            )
            self.assertEqual(
                evidence["instruction_families"]["control_flow"]["engines"]
                ["llm"]["verified"],
                1,
            )
            self.assertFalse(summary["release_gates"]["loader_validation"])
            library = Path(summary["output_library"])
            self.assertTrue(library.is_file())
            self.assertEqual(library.read_bytes()[4], 2)

    def test_module_blockers_preserve_verified_partial_translation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            blocked = {
                "status": "unsupported_module",
                "can_translate": False,
                "pre_release_candidate": False,
                "blockers": [
                    {
                        "code": "FIXTURE_MODULE_BLOCKER",
                        "message": "fixture keeps the complete-module gate closed",
                    }
                ],
                "warnings": [],
                "counts": {"blockers": 1, "warnings": 0},
            }

            with patch(
                "armport.pipeline.assess_module_eligibility",
                return_value=blocked,
            ):
                summary = run_pipeline(
                    RunOptions(
                        input_elf=source,
                        output_dir=output,
                        provider=_AddOneProvider(),
                        assembler_command="aarch64-linux-gnu-as",
                        linker_command="aarch64-linux-gnu-ld",
                        allow_non_android_toolchain=True,
                    )
                )

            report = json.loads(
                Path(summary["artifacts"]["partial_translation_report"])
                .read_text(encoding="utf-8")
            )

        self.assertEqual(summary["status"], "partial_translation")
        self.assertTrue(summary["partial_output"])
        self.assertIsNone(summary["output_library"])
        self.assertFalse(summary["pre_release"])
        self.assertFalse(summary["release_gates"]["complete_native_link"])
        self.assertEqual(report["status"], "partial_translation")
        self.assertEqual(
            report["translation_admission"]["functions_verified"], 1
        )
        self.assertEqual(len(report["outputs"]["assemblies"]), 1)
        self.assertEqual(len(report["outputs"]["objects"]), 1)
        self.assertIsNone(report["outputs"]["shared_library"])
        self.assertFalse((output / "input_arm64.so").exists())

    def test_cli_run_executes_every_stage_without_manual_commands(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            write_arm_elf(source)
            fixture = (
                Path(__file__).parent / "fixtures" / "add_one_provider.py"
            ).resolve()
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(
                (Path(__file__).parents[1] / "src").resolve()
            )
            completed = subprocess.run(
                [
                    "python3",
                    "-m",
                    "armport",
                    "run",
                    str(source),
                    "--output-dir",
                    str(output),
                    "--provider-command",
                    f"python3 {fixture}",
                    "--assembler",
                    "aarch64-linux-gnu-as",
                    "--linker",
                    "aarch64-linux-gnu-ld",
                    "--allow-non-android-toolchain",
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
                env=environment,
            )

            self.assertEqual(completed.returncode, 0, completed.stderr)
            summary = json.loads(completed.stdout)
            self.assertEqual(summary["status"], "linked")
            self.assertTrue(Path(summary["output_library"]).is_file())
            self.assertIn('"stage": "scan"', completed.stderr)
            self.assertIn('"stage": "complete"', completed.stderr)

    def test_pipeline_runs_configured_loader_gate_automatically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.o"
            output = root / "out"
            runner = root / "loader.py"
            write_arm_elf(source)
            runner.write_text(
                (
                    "import json, sys\n"
                    "request = json.load(sys.stdin)\n"
                    "print(json.dumps({'status': 'ok', 'loaded': True, "
                    "'constructors': 'completed', 'resolved_exports': "
                    "request['expected_exports'], 'evidence': {"
                    "'executed': True, 'architecture': 'aarch64', "
                    "'library_sha256': request['library_sha256'], "
                    "'runtime': 'fixture'}}))\n"
                ),
                encoding="utf-8",
            )

            summary = run_pipeline(
                RunOptions(
                    input_elf=source,
                    output_dir=output,
                    provider=_AddOneProvider(),
                    assembler_command="aarch64-linux-gnu-as",
                    linker_command="aarch64-linux-gnu-ld",
                    allow_non_android_toolchain=True,
                    loader_command=f"python3 {runner}",
                )
            )

        self.assertEqual(summary["status"], "linked")
        self.assertTrue(summary["release_gates"]["loader_validation"])
        self.assertFalse(summary["pre_release"])

    @unittest.skipUnless(shutil.which("objdump"), "objdump is required")
    def test_paired_samples_oracle_exercises_real_elf_pipeline(self) -> None:
        project = Path(__file__).parents[1]
        armv7 = project / "samples/armeabi-v7a/libdatastore_shared_counter.so"
        aarch64 = project / "samples/arm64-v8a/libdatastore_shared_counter.so"
        if not armv7.is_file() or not aarch64.is_file():
            self.skipTest("paired sample libraries are not present")
        fixture = (
            Path(__file__).parent / "fixtures" / "sample_oracle_provider.py"
        ).resolve()
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "out"
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str((project / "src").resolve())
            completed = subprocess.run(
                [
                    "python3",
                    "-m",
                    "armport",
                    "run",
                    str(armv7),
                    "--output-dir",
                    str(output),
                    "--provider-command",
                    f"python3 {fixture} --elf {aarch64}",
                    "--assembler",
                    "aarch64-linux-gnu-as",
                    "--linker",
                    "aarch64-linux-gnu-ld",
                    "--allow-non-android-toolchain",
                    "--allow-partial",
                ],
                text=True,
                capture_output=True,
                check=False,
                timeout=60,
                env=environment,
            )

            self.assertEqual(completed.returncode, 2, completed.stderr)
            summary = json.loads(completed.stdout)
            self.assertEqual(summary["status"], "partial_translation")
            self.assertTrue(summary["partial_output"])
            self.assertIsNone(summary["output_library"])
            manifests = [
                json.loads(path.read_text(encoding="utf-8"))
                for path in (output / "manifests").glob("*.json")
            ]
            oracle = [
                item
                for item in manifests
                if item.get("model_metadata", {}).get("oracle_symbol")
            ]
            self.assertEqual(len(oracle), 1)
            self.assertEqual(oracle[0]["status"], "verified")
            extracted = [
                json.loads(line)
                for line in (output / "functions.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
                if line
            ]
            wrapper = next(
                item
                for item in extracted
                if item["symbol"].endswith("nativeGetCounterValue")
            )
            self.assertEqual(
                wrapper["calls"],
                [
                    "_ZN9datastore15GetCounterValueEPNSt6__ndk16atomicIjEE"
                ],
            )


if __name__ == "__main__":
    unittest.main()
