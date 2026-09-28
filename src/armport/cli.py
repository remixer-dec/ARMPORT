"""Command-line interface. `armport run` is the primary workflow."""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any

from . import __version__
from .analyze import analyze_functions, load_prototypes
from .apk import translate_apk
from .config import LoadedRunConfig, load_run_config
from .address_profile import resolve_address_profile
from .errors import (
    ArmportError,
    DependencyError,
    InputError,
    ProviderError,
    ToolchainError,
)
from .extract import scan_elf
from .io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from .inventory import assess_module_eligibility, inventory_elf
from .layout import plan_layouts, validate_and_freeze_layouts
from .link import link_shared_library
from .module_builder import plan_module_reconstruction
from .ownership import build_executable_ownership
from .pipeline import RunOptions, run_pipeline
from .provider import CommandProvider, HttpJsonProvider, ModelProvider, RecordingProvider
from .project_service import serve_dashboard
from .progress_reporting import ProgressReporter
from .release import command_identity
from .sr_forms import run_sr_form_census
from .sr_qualify import run_sr_a4_pilot
from .target_profile import (
    DEPENDENCY_RESOLUTION_SCHEMA_VERSION,
    load_target_profile,
    resolve_target_dependencies,
)
from .translate import translate_functions
from .translation_artifacts import publish_translation_artifacts
from .validate import run_validation_suite
from .verify import resolve_assembler, verify_translations

EXIT_SUCCESS = 0
EXIT_INCOMPLETE = 2
EXIT_INPUT = 3
EXIT_PROVIDER = 4
EXIT_TOOLCHAIN = 5
EXIT_IO = 6
EXIT_INTERNAL = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="armport",
        description="Strict learned ARMv7-to-AArch64 recompilation harness",
    )
    parser.add_argument(
        "--version", action="version", version=f"armport {__version__}"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser(
        "run", help="execute scan through link without manual stage execution"
    )
    run.add_argument("elf", type=Path)
    run.add_argument(
        "--config",
        type=Path,
        help="strict versioned release profile; explicit CLI options override it",
    )
    run.add_argument("-o", "--output-dir", type=Path)
    run.add_argument(
        "--target-profile",
        type=Path,
        help="strict ARMv7-to-AArch64 dependency and runtime profile",
    )
    run.add_argument(
        "--target-reference-elf",
        type=Path,
        help=(
            "optional paired AArch64 consumer used to corroborate dependency "
            "and import mappings"
        ),
    )
    _add_provider_options(run, required=False, defaults=False)
    _add_analysis_options(run, defaults=False)
    _add_toolchain_options(run, include_linker=True, defaults=False)
    run.add_argument(
        "--layouts",
        type=Path,
        help="optional pre-approved layouts; default asks the provider automatically",
    )
    run.add_argument(
        "--target-style",
        choices=["debug", "speed", "size", "unknown_production"],
        default=None,
    )
    run.add_argument(
        "--address-profile",
        choices=["compat32", "wide_data64"],
    )
    run.add_argument(
        "--translation-route",
        type=_translation_route,
        help="ordered comma-separated engine names (available: rules, llm, edge)",
    )
    run.add_argument("--jobs", type=_positive_int)
    run.add_argument("--model-jobs", type=_positive_int)
    run.add_argument("--model-request-limit", type=_positive_int)
    run.add_argument(
        "--allow-partial", action=argparse.BooleanOptionalAction, default=None
    )
    run.add_argument("--force", action=argparse.BooleanOptionalAction, default=None)
    run.add_argument("-L", "--library-path", action="append", type=Path)
    run.add_argument("-l", "--library", action="append")
    run.add_argument("--linker-arg", action="append")
    run.add_argument("--validation-suite", type=Path)
    run.add_argument("--validation-command")
    run.add_argument("--validation-timeout", type=_positive_int)
    run.add_argument(
        "--loader-command",
        help="external AArch64/Android loader runner reading one JSON request",
    )
    run.add_argument("--loader-timeout", type=_positive_int)
    run.add_argument(
        "--application-suite",
        type=Path,
        help="controlled exported-path application suite",
    )
    run.add_argument(
        "--application-command",
        help="external AArch64 application runner reading one JSON request",
    )
    run.add_argument("--application-timeout", type=_positive_int)
    run.add_argument(
        "--reproducibility-runs",
        type=_at_least_two,
        default=None,
        help="identical final link executions required for pre-release",
    )

    apk = commands.add_parser(
        "apk", help="translate missing ARM64 libraries and rebuild an APK"
    )
    apk.add_argument("apk", type=Path, help="input APK containing armeabi-v7a libraries")
    apk.add_argument("--config", type=Path, required=True, help="ARMport release profile used for each translated library")
    apk.add_argument("-o", "--output", type=Path, required=True, help="rebuilt APK path")
    apk.add_argument("--work-dir", type=Path, help="directory for inventory, plans, and per-library runs")
    apk.add_argument("--zipalign", help="zipalign executable or command; discovered from PATH by default")
    apk.add_argument("--apksigner", help="apksigner executable or command; discovered from PATH by default")
    apk.add_argument("--keystore", type=Path, help="APK signing keystore")
    apk.add_argument("--key-alias", help="keystore alias used for APK signing")
    apk.add_argument("--ks-pass-env", help="environment variable holding the keystore password")
    apk.add_argument("--key-pass-env", help="optional environment variable holding the key password")
    apk.add_argument("--key", type=Path, help="unencrypted PKCS#8 private key for APK signing")
    apk.add_argument("--cert", type=Path, help="X.509 certificate paired with --key")
    apk.add_argument(
        "--allow-unsigned",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="emit a diagnostic-only unsigned APK (or use config.apk.allow_unsigned)",
    )
    apk.add_argument("--validation-command", help="optional device runner reading one APK validation request as JSON")
    apk.add_argument("--validation-timeout", type=_positive_int)
    apk.add_argument(
        "--preserve-existing-arm64",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="reuse valid arm64-v8a peers already in the APK (default: true; configurable)",
    )

    scan = commands.add_parser("scan", help="strictly extract one ARMv7 ELF")
    scan.add_argument("elf", type=Path)
    scan.add_argument("-o", "--output-dir", type=Path, required=True)
    scan.add_argument(
        "--isa-state-evidence",
        type=Path,
        help="optional source-bound external ISA-state evidence",
    )
    scan.add_argument("--runtime-reference", type=Path, nargs=2,
                      metavar=("ARCHIVE", "CORRESPONDENCES"),
                      help="replay reference runtime object relocations to prove missing entry state")

    analyze = commands.add_parser(
        "analyze", help="classify functions and create layout candidates"
    )
    analyze.add_argument("functions", type=Path)
    analyze.add_argument("-o", "--output-dir", type=Path, required=True)
    analyze.add_argument(
        "--inventory",
        type=Path,
        help="optional module_inventory.json for import and JNI evidence",
    )
    analyze.add_argument(
        "--address-profile",
        choices=["compat32", "wide_data64"],
    )
    _add_analysis_options(analyze)

    translate = commands.add_parser(
        "translate", help="plan layouts and translate all supported functions"
    )
    translate.add_argument("functions", type=Path)
    translate.add_argument("--context", type=Path, required=True)
    translate.add_argument("--layout-candidates", type=Path, required=True)
    translate.add_argument("--layouts", type=Path)
    translate.add_argument("-o", "--output-dir", type=Path, required=True)
    translate.add_argument(
        "--target-style",
        choices=["debug", "speed", "size", "unknown_production"],
        default="unknown_production",
    )
    translate.add_argument(
        "--address-profile",
        choices=["compat32", "wide_data64"],
    )
    translate.add_argument(
        "--target",
        default="aarch64-linux-android21",
        help="target triple included in translation identity",
    )
    translate.add_argument(
        "--translation-route",
        type=_translation_route,
        default=["llm"],
        help="ordered comma-separated engine names (available: rules, llm, edge)",
    )
    translate.add_argument("--target-profile", type=Path)
    translate.add_argument("--target-reference-elf", type=Path)
    translate.add_argument(
        "--inventory", type=Path,
        help="module_inventory.json used by the normal dependency resolver",
    )
    translate.add_argument(
        "--dependency-resolution", type=Path,
        help="previously frozen dependency-resolution.json",
    )
    translate.add_argument("--jobs", type=_positive_int, default=1)
    translate.add_argument("--force", action="store_true")
    _add_provider_options(translate, required=False)

    verify = commands.add_parser(
        "verify", help="assemble, lint, and optionally repair translations once"
    )
    verify.add_argument("functions", type=Path)
    verify.add_argument("--manifest-dir", type=Path, required=True)
    verify.add_argument("--context", type=Path, required=True)
    verify.add_argument("--layout-candidates", type=Path, required=True)
    verify.add_argument("--layouts", type=Path, required=True)
    verify.add_argument("-o", "--object-dir", type=Path, required=True)
    _add_provider_options(verify, required=False)
    _add_toolchain_options(verify, include_linker=False)

    link = commands.add_parser("link", help="link verified objects")
    link.add_argument("--manifest-dir", type=Path, required=True)
    link.add_argument("--object-dir", type=Path, required=True)
    link.add_argument("-o", "--output", type=Path, required=True)
    _add_toolchain_options(link, include_linker=True)
    link.add_argument("-L", "--library-path", action="append", type=Path, default=[])
    link.add_argument("-l", "--library", action="append", default=[])
    link.add_argument("--linker-arg", action="append", default=[])

    validate = commands.add_parser(
        "validate", help="differentially execute a function test suite"
    )
    validate.add_argument("original", type=Path)
    validate.add_argument("translated", type=Path)
    validate.add_argument("--suite", type=Path, required=True)
    validate.add_argument("--runner-command", required=True)
    validate.add_argument("--timeout", type=_positive_int, default=120)
    validate.add_argument("-o", "--output", type=Path)

    ui = commands.add_parser(
        "ui", help="serve the project dashboard and safe pipeline controls"
    )
    ui.add_argument(
        "--workspace",
        type=Path,
        default=Path("armport-workspace"),
        help="workspace root (default: ./armport-workspace)",
    )
    ui.add_argument(
        "--host",
        default="127.0.0.1",
        help="localhost bind host (default: 127.0.0.1)",
    )
    ui.add_argument(
        "--port",
        type=_nonnegative_int,
        default=8787,
        help="local port, or 0 to choose an available port (default: 8787)",
    )
    ui.add_argument(
        "--allow-remote",
        action="store_true",
        help="permit an unauthenticated non-loopback bind (development use only)",
    )

    sr = commands.add_parser("sr", help="whole-image static recompilation tools")
    sr_commands = sr.add_subparsers(dest="sr_command", required=True)
    sr_census = sr_commands.add_parser(
        "census", help="build the SR instruction-instance and form census"
    )
    sr_census.add_argument("source", type=Path, help="source ELF32 ARM image")
    sr_census.add_argument("packets", type=Path, help="accepted function packets")
    sr_census.add_argument("--library", required=True, help="source library label")
    sr_census.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_census.add_argument(
        "--ir-census", type=Path, help="optional P3 Dynarmic IR census JSONL"
    )
    sr_census.add_argument(
        "--structural-scope",
        type=Path,
        help="canonical exact-PC scope, including explicitly unowned PCs",
    )
    sr_census.add_argument(
        "--executable-ownership",
        type=Path,
        help="ownership ledger required to canonicalize proved shared-tail PCs",
    )
    sr_census.add_argument("--expected-packet-pcs", type=_nonnegative_int)
    sr_census.add_argument("--expected-structural-pcs", type=_nonnegative_int)
    sr_census.add_argument("--expected-base-instances", type=_nonnegative_int)
    sr_qualify = sr_commands.add_parser(
        "qualify-pilot", help="run the SR-A4 orchestrator over the frozen A3 pilot"
    )
    sr_qualify.add_argument("--endpoint", required=True)
    sr_qualify.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    sr_qualify.add_argument("--census", type=Path, required=True)
    sr_qualify.add_argument("--cache", type=Path, required=True)
    sr_qualify.add_argument("-o", "--output-dir", type=Path, required=True)
    return parser


def main(arguments: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(arguments)
    try:
        if args.command == "run":
            summary = _run(args)
            print(json.dumps(summary, indent=2, sort_keys=True))
            return (
                EXIT_SUCCESS
                if summary["status"] == "linked"
                else EXIT_INCOMPLETE
            )
        if args.command == "apk":
            report = translate_apk(
                args.apk,
                config_path=args.config,
                output_apk=args.output,
                work_dir=args.work_dir,
                zipalign_command=args.zipalign,
                apksigner_command=args.apksigner,
                keystore=args.keystore,
                key_alias=args.key_alias,
                keystore_password_env=args.ks_pass_env,
                key_password_env=args.key_pass_env,
                private_key=args.key,
                certificate=args.cert,
                allow_unsigned=args.allow_unsigned,
                validation_command=args.validation_command,
                validation_timeout=args.validation_timeout,
                preserve_existing_arm64=args.preserve_existing_arm64,
                progress=_print_progress,
            )
            print(json.dumps(report, indent=2, sort_keys=True))
            return (
                EXIT_SUCCESS
                if report["status"] == "packaged"
                else EXIT_INCOMPLETE
            )
        if args.command == "ui":
            serve_dashboard(
                args.workspace,
                host=args.host,
                port=args.port,
                allow_remote=args.allow_remote,
            )
            return EXIT_SUCCESS
        if args.command == "sr":
            if args.sr_command == "qualify-pilot":
                token = os.environ.get(args.auth_token_env)
                if not token:
                    parser.error(f"missing {args.auth_token_env}")
                report = run_sr_a4_pilot(
                    endpoint=args.endpoint,
                    token=token,
                    census=args.census,
                    cache_dir=args.cache,
                    output_dir=args.output_dir,
                )
                exact = report["exact_pc"]
                print(
                    f"sr-a4-pilot={report['decision']} forms={report['forms']} "
                    f"instances={report['instances']} exact_pc="
                    f"{exact['accepted_numerator']}/{exact['accepted_denominator']} "
                    f"traps={report['status_counts'].get('trap', 0)} "
                    f"deterministic={str(report['deterministic_ledger_replay']).lower()} "
                    f"cache_hits={report['cache']['hits']}"
                )
                return EXIT_SUCCESS if report["decision"] == "PASS" else EXIT_INCOMPLETE
            if args.sr_command != "census":
                parser.error(f"unknown SR command {args.sr_command}")
            report = run_sr_form_census(
                source=args.source,
                packets=args.packets,
                library=args.library,
                output_dir=args.output_dir,
                structural_scope=args.structural_scope,
                executable_ownership=args.executable_ownership,
                ir_census=args.ir_census,
                expected_packet_pcs=args.expected_packet_pcs,
                expected_structural_pcs=args.expected_structural_pcs,
                expected_base_instances=args.expected_base_instances,
            )
            counts = report["counts"]
            print(
                f"sr-census decision={report['gate']['decision']} "
                f"library={report['library']} pcs={counts['mapped_pcs']}/"
                f"{counts['census_pcs']} packet_pcs={counts['mapped_packet_pcs']}/"
                f"{counts['packet_pcs']} instances={counts['instances']} "
                f"base_instances={counts['base_instances_without_it_context']} "
                f"forms={counts['forms']} unknown={counts['unknown_or_undecodable']} "
                f"it_split_delta={counts['it_context_split_delta']}"
            )
            return EXIT_SUCCESS if report["status"] == "passed" else EXIT_INCOMPLETE
        if args.command == "scan":
            result = _scan(args)
        elif args.command == "analyze":
            result = _analyze(args)
        elif args.command == "translate":
            result = _translate(args)
        elif args.command == "verify":
            result = _verify(args)
        elif args.command == "link":
            result = _link(args)
        elif args.command == "validate":
            result = _validate(args)
        else:
            parser.error(f"unknown command {args.command}")
            return 2
        print(json.dumps(result, indent=2, sort_keys=True))
        if args.command == "validate" and result.get("status") != "passed":
            return EXIT_INCOMPLETE
        return EXIT_SUCCESS
    except ProviderError as error:
        print(f"armport: {error}", file=sys.stderr)
        return EXIT_PROVIDER
    except (DependencyError, ToolchainError) as error:
        print(f"armport: {error}", file=sys.stderr)
        return EXIT_TOOLCHAIN
    except (InputError, ValueError, json.JSONDecodeError) as error:
        print(f"armport: {error}", file=sys.stderr)
        return EXIT_INPUT
    except OSError as error:
        print(f"armport: {error}", file=sys.stderr)
        return EXIT_IO
    except ArmportError as error:
        print(f"armport: {error}", file=sys.stderr)
        return EXIT_INTERNAL


def _run(args: argparse.Namespace) -> dict[str, Any]:
    loaded = load_run_config(args.config) if args.config else None
    settings = loaded.settings if loaded else {}

    def option(
        cli_name: str, default: Any, config_name: str | None = None
    ) -> Any:
        cli_value = getattr(args, cli_name)
        if cli_value is not None:
            return cli_value
        return settings.get(config_name or cli_name, default)

    route = option("translation_route", ["llm"])
    provider, provider_identity = _run_provider(
        args, loaded, required=bool({"llm", "edge"} & set(route))
    )
    output = option("output_dir", Path("armport-out") / args.elf.stem)
    return run_pipeline(
        RunOptions(
            input_elf=args.elf,
            output_dir=output,
            provider=provider,
            prototypes_path=option("prototypes", None),
            approved_layouts_path=option("layouts", None),
            target_style=option("target_style", "unknown_production"),
            address_profile=option("address_profile", None),
            translation_route=route,
            target_profile_path=option("target_profile", None),
            target_reference_elf=option("target_reference_elf", None),
            jobs=option("jobs", 1),
            model_jobs=option("model_jobs", 1),
            model_request_limit=option("model_request_limit", None),
            translation_resource_budget=settings.get(
                "translation_resource_budget"
            ),
            max_instructions=option("max_instructions", 1500),
            assembler_command=option("assembler", None),
            runtime_compiler_command=option("runtime_compiler", None),
            linker_command=option("linker", None),
            target=option("target", "aarch64-linux-android21"),
            sysroot=option("sysroot", None),
            allow_non_android_toolchain=option(
                "allow_non_android_toolchain", False
            ),
            allow_partial=option("allow_partial", False),
            force=option("force", False),
            library_paths=option("library_path", [], "library_paths"),
            libraries=option("library", [], "libraries"),
            linker_arguments=option("linker_arg", [], "linker_arguments"),
            validation_suite=option("validation_suite", None),
            validation_command=option("validation_command", None),
            validation_timeout=option("validation_timeout", 120),
            loader_command=option("loader_command", None),
            loader_timeout=option("loader_timeout", 120),
            application_suite=option("application_suite", None),
            application_command=option("application_command", None),
            application_timeout=option("application_timeout", 120),
            reproducibility_runs=option("reproducibility_runs", 2),
            config_path=loaded.path if loaded else None,
            config_sha256=loaded.sha256 if loaded else None,
            config_overrides=_material_config_overrides(args),
            provider_identity=provider_identity,
        ),
        progress=_print_progress,
    )


def _scan(args: argparse.Namespace) -> dict[str, Any]:
    inventory = inventory_elf(args.elf)
    functions, rejected = scan_elf(
        args.elf,
        runtime_reference=tuple(args.runtime_reference) if args.runtime_reference else None,
        isa_state_evidence=(
            read_json(args.isa_state_evidence)
            if args.isa_state_evidence is not None
            else None
        ),
        progress=_print_progress,
    )
    executable_ownership = build_executable_ownership(
        inventory, functions, rejected, image=args.elf.read_bytes()
    )
    module_plan = plan_module_reconstruction(args.elf, inventory, functions)
    inventory["eligibility"] = assess_module_eligibility(
        inventory,
        functions,
        rejected,
        module_plan,
        executable_ownership=executable_ownership,
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "module_inventory.json", inventory)
    write_json(args.output_dir / "module_plan.json", module_plan)
    write_json(
        args.output_dir / "executable-ownership.json", executable_ownership
    )
    write_jsonl(args.output_dir / "functions.jsonl", functions)
    write_jsonl(args.output_dir / "rejected_decode.jsonl", rejected)
    ownership_counts = executable_ownership["denominator"]["byte_counts"]
    return {
        "functions": len(functions),
        "rejected_decode": len(rejected),
        "deferred_unreachable_bytes": int(
            ownership_counts.get("deferred_unreachable_bytes", 0)
        ),
        "rejected_executable_bytes": int(
            ownership_counts.get("rejected_bytes", 0)
        ),
        "sr_unowned_a32_bytes": int(
            ownership_counts.get("sr_unowned_a32_bytes", 0)
        ),
        "unowned_executable_bytes": int(
            ownership_counts.get("unowned_bytes", 0)
        ),
        "module_eligibility": inventory["eligibility"]["status"],
        "module_blockers": inventory["eligibility"]["counts"]["blockers"],
        "module_reconstruction": module_plan["status"],
        "executable_ownership_complete": executable_ownership["denominator"][
            "complete"
        ],
        "output_dir": str(args.output_dir),
    }


def _analyze(args: argparse.Namespace) -> dict[str, Any]:
    packets = list(read_jsonl(args.functions))
    analyzed, context, candidates = analyze_functions(
        packets,
        prototypes=load_prototypes(args.prototypes),
        inventory=read_json(args.inventory) if args.inventory else None,
        max_instructions=args.max_instructions,
        address_profile=args.address_profile,
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.output_dir / "analyzed_functions.jsonl", analyzed)
    write_json(args.output_dir / "module_context.json", context)
    write_json(args.output_dir / "layout_candidates.json", candidates)
    return {
        "functions": len(analyzed),
        "lanes": context["lane_counts"],
        "layout_candidates": len(candidates["object_candidates"]),
        "output_dir": str(args.output_dir),
    }


def _translate(args: argparse.Namespace) -> dict[str, Any]:
    provider = _provider_from_args(
        args,
        required=bool({"llm", "edge"} & set(args.translation_route)),
    )
    packets = list(read_jsonl(args.functions))
    context = read_json(args.context)
    candidates = read_json(args.layout_candidates)
    selected_profile = resolve_address_profile(args.address_profile)
    analyzed_profile = context.get("address_profile", "compat32")
    if analyzed_profile != selected_profile:
        raise InputError(
            "standalone translate address profile differs from the analysis artifact"
        )
    target_profile = (
        load_target_profile(args.target_profile) if args.target_profile else None
    )
    if target_profile is not None:
        context["target_profile"] = {
            "configured": True,
            "name": target_profile["name"],
            "profile_id": target_profile["profile_id"],
            "profile_sha256": target_profile["profile_sha256"],
        }
        if args.dependency_resolution:
            dependency_resolution = read_json(args.dependency_resolution)
            if (
                dependency_resolution.get("schema_version")
                != DEPENDENCY_RESOLUTION_SCHEMA_VERSION
                or dependency_resolution.get("profile", {}).get("id")
                != target_profile["profile_id"]
            ):
                raise InputError(
                    "frozen dependency resolution does not match the target profile"
                )
        elif args.inventory:
            dependency_resolution = resolve_target_dependencies(
                source_inventory=read_json(args.inventory),
                profile=target_profile,
                target_reference_elf=args.target_reference_elf,
            )
        else:
            raise InputError(
                "--target-profile requires --dependency-resolution or --inventory"
            )
        if (
            selected_profile == "wide_data64"
            and dependency_resolution.get("status") != "resolved"
        ):
            raise InputError(
                "wide_data64 target profile dependency resolution is not closed"
            )
        context["dependency_resolution"] = dependency_resolution
    if args.layouts:
        frozen = validate_and_freeze_layouts(read_json(args.layouts), candidates)
    else:
        frozen = plan_layouts(
            provider=provider,
            candidates=candidates,
            module_context=context,
            functions=packets,
            address_profile=selected_profile,
        )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "approved_layouts.json", frozen)
    manifests, failures = translate_functions(
        packets,
        provider=provider,
        module_context=context,
        layout_candidates=candidates,
        frozen_layouts=frozen,
        generated_dir=args.output_dir / "generated",
        manifest_dir=args.output_dir / "manifests",
        target_style=args.target_style,
        target=args.target,
        translation_route=args.translation_route,
        address_profile=args.address_profile,
        jobs=args.jobs,
        force=args.force,
        artifact_dir=args.output_dir,
        engines={
        }
        or None,
    )
    write_jsonl(args.output_dir / "failures.jsonl", failures)
    return {
        "manifests": len(manifests),
        "failures": len(failures),
        "output_dir": str(args.output_dir),
    }


def _verify(args: argparse.Namespace) -> dict[str, Any]:
    packets = list(read_jsonl(args.functions))
    manifests = _read_manifests(args.manifest_dir)
    provider = _provider_from_args(args, required=False)
    assembler = resolve_assembler(
        args.assembler,
        target=args.target,
        sysroot=args.sysroot,
        allow_gnu_as=args.allow_non_android_toolchain,
    )
    verified, failures = verify_translations(
        packets,
        manifests,
        assembler=assembler,
        object_dir=args.object_dir,
        manifest_dir=args.manifest_dir,
        module_context=read_json(args.context),
        layout_candidates=read_json(args.layout_candidates),
        frozen_layouts=read_json(args.layouts),
        provider=provider,
    )
    artifact_dir = args.manifest_dir.parent
    if (artifact_dir / "translation-plan.json").is_file():
        publish_translation_artifacts(
            artifact_dir,
            packets=packets,
            manifests=verified,
        )
    write_jsonl(args.object_dir / "failures.jsonl", failures)
    return {
        "verified": sum(item.get("status") == "verified" for item in verified),
        "failures": len(failures),
        "object_dir": str(args.object_dir),
    }


def _link(args: argparse.Namespace) -> dict[str, Any]:
    output = link_shared_library(
        _read_manifests(args.manifest_dir),
        object_dir=args.object_dir,
        output=args.output,
        linker_command=args.linker,
        target=args.target,
        sysroot=args.sysroot,
        allow_gnu_ld=args.allow_non_android_toolchain,
        library_paths=args.library_path,
        libraries=args.library,
        extra_arguments=args.linker_arg,
    )
    return {"status": "linked", "output": str(output)}


def _validate(args: argparse.Namespace) -> dict[str, Any]:
    result = run_validation_suite(
        original_library=args.original,
        translated_library=args.translated,
        suite_path=args.suite,
        runner_command=args.runner_command,
        timeout_seconds=args.timeout,
    )
    if args.output:
        write_json(args.output, result)
    return result


def _read_manifests(directory: Path) -> list[dict[str, Any]]:
    return [
        read_json(path)
        for path in sorted(directory.glob("*.json"))
        if path.is_file()
    ]


def _nonnegative_int(value: str) -> int:
    parsed = int(value)
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be zero or greater")
    return parsed


def _add_provider_options(
    parser: argparse.ArgumentParser, *, required: bool, defaults: bool = True
) -> None:
    providers = parser.add_mutually_exclusive_group(required=required)
    providers.add_argument(
        "--provider-command",
        help="adapter command reading one JSON request and writing one JSON response",
    )
    providers.add_argument(
        "--provider-url",
        help="HTTP endpoint accepting and returning the native ARMport JSON contract",
    )
    providers.add_argument(
        "--record-requests",
        type=Path,
        help="record model requests without responding (diagnostic only)",
    )
    parser.add_argument(
        "--provider-token-env",
        default="ARMPORT_API_KEY" if defaults else None,
        help="environment variable containing the HTTP bearer token",
    )
    parser.add_argument(
        "--provider-timeout",
        type=_positive_int,
        default=600 if defaults else None,
    )


def _add_analysis_options(
    parser: argparse.ArgumentParser, *, defaults: bool = True
) -> None:
    parser.add_argument("--prototypes", type=Path)
    parser.add_argument(
        "--max-instructions",
        type=_positive_int,
        default=1500 if defaults else None,
    )


def _add_toolchain_options(
    parser: argparse.ArgumentParser,
    *,
    include_linker: bool,
    defaults: bool = True,
) -> None:
    parser.add_argument("--assembler", help="Android Clang assembler command")
    parser.add_argument(
        "--runtime-compiler",
        help="Android C compiler command for the ARMport-owned wide runtime",
    )
    if include_linker:
        parser.add_argument("--linker", help="Android Clang linker command")
    parser.add_argument(
        "--target", default="aarch64-linux-android21" if defaults else None
    )
    parser.add_argument("--sysroot", type=Path)
    parser.add_argument(
        "--allow-non-android-toolchain",
        action=argparse.BooleanOptionalAction,
        default=False if defaults else None,
        help="permit GNU AArch64 tools for local harness testing",
    )


def _provider_from_args(
    args: argparse.Namespace, *, required: bool
) -> ModelProvider | None:
    if getattr(args, "provider_command", None):
        return CommandProvider(
            args.provider_command,
            timeout_seconds=args.provider_timeout or 600,
        )
    if getattr(args, "provider_url", None):
        return HttpJsonProvider(
            args.provider_url,
            token_env=args.provider_token_env or "ARMPORT_API_KEY",
            timeout_seconds=args.provider_timeout or 600,
        )
    if getattr(args, "record_requests", None):
        return RecordingProvider(args.record_requests)
    if required:
        raise ProviderError("a model provider is required")
    return None


def _run_provider(
    args: argparse.Namespace,
    loaded: LoadedRunConfig | None,
    *,
    required: bool,
) -> tuple[ModelProvider | None, dict[str, Any]]:
    cli_provider = _provider_from_args(args, required=False)
    if cli_provider is not None:
        timeout = args.provider_timeout or 600
        if args.provider_command:
            identity = {
                "kind": "command",
                "command_digest": stable_digest(args.provider_command),
                "timeout": timeout,
                "adapter": command_identity(
                    args.provider_command, fallback_clang=False
                ),
            }
        elif args.provider_url:
            identity = {
                "kind": "http",
                "endpoint_digest": stable_digest(args.provider_url),
                "token_env": args.provider_token_env or "ARMPORT_API_KEY",
                "timeout": timeout,
            }
        else:
            identity = {
                "kind": "record",
                "directory": str(args.record_requests.resolve()),
            }
        return cli_provider, identity

    definition = loaded.provider if loaded else None
    if not definition:
        if required:
            raise ProviderError(
                "the selected model route requires a provider in --config or on the command line"
            )
        return None, {
            "kind": "none",
            "reason": "translation route does not use a model engine",
        }
    kind = definition["kind"]
    timeout = int(
        args.provider_timeout
        if args.provider_timeout is not None
        else definition.get("timeout", 600)
    )
    if kind == "command":
        command = str(definition["command"])
        return CommandProvider(command, timeout_seconds=timeout), {
            "kind": kind,
            "command_digest": stable_digest(command),
            "timeout": timeout,
            "adapter": command_identity(command, fallback_clang=False),
        }
    if kind == "http":
        url = str(definition["url"])
        token_env = str(
            args.provider_token_env
            if args.provider_token_env is not None
            else definition.get("token_env", "ARMPORT_API_KEY")
        )
        return HttpJsonProvider(
            url, token_env=token_env, timeout_seconds=timeout
        ), {
            "kind": kind,
            "endpoint_digest": stable_digest(url),
            "token_env": token_env,
            "timeout": timeout,
        }
    directory = Path(definition["directory"])
    return RecordingProvider(directory), {
        "kind": kind,
        "directory": str(directory),
    }


def _material_config_overrides(args: argparse.Namespace) -> list[str]:
    """Return profile-covered CLI values that can change release behavior."""

    names = {
        "allow_non_android_toolchain",
        "allow_partial",
        "application_command",
        "application_suite",
        "application_timeout",
        "assembler",
        "jobs",
        "model_jobs",
        "model_request_limit",
        "layouts",
        "library",
        "library_path",
        "linker",
        "linker_arg",
        "loader_command",
        "loader_timeout",
        "max_instructions",
        "prototypes",
        "provider_command",
        "provider_timeout",
        "provider_token_env",
        "provider_url",
        "record_requests",
        "reproducibility_runs",
        "runtime_compiler",
        "sysroot",
        "target",
        "target_style",
        "address_profile",
        "target_profile",
        "target_reference_elf",
        "translation_route",
        "validation_command",
        "validation_suite",
        "validation_timeout",
    }
    return sorted(
        name for name in names if getattr(args, name, None) is not None
    )


_CLI_PROGRESS_REPORTER: ProgressReporter | None = None

_PIPELINE_PROGRESS_STAGES = (
    "inventory",
    "target_resolve",
    "scan",
    "eligibility",
    "analyze",
    "layout",
    "function_production",
    "function_publication",
    "link",
    "elf_audit",
    "loader_validate",
    "validate",
    "application_validate",
    "reproduce",
    "publish",
    "complete",
)
_PIPELINE_PROGRESS_STAGE_NUMBERS = {
    stage: index
    for index, stage in enumerate(_PIPELINE_PROGRESS_STAGES, 1)
}


def _progress_stage_label(stage: str) -> str:
    """Add the canonical pipeline position to human/remote stage labels."""

    number = _PIPELINE_PROGRESS_STAGE_NUMBERS.get(stage)
    if number is None:
        return stage
    return f"{stage} [{number}/{len(_PIPELINE_PROGRESS_STAGES)}]"


def _print_progress(stage: str, detail: dict[str, Any]) -> None:
    global _CLI_PROGRESS_REPORTER
    labeled_stage = _progress_stage_label(stage)
    print(
        json.dumps({"stage": labeled_stage, **detail}, sort_keys=True),
        file=sys.stderr,
        flush=True,
    )
    if _CLI_PROGRESS_REPORTER is None:
        _CLI_PROGRESS_REPORTER = ProgressReporter(script_name="armport")
    remote_detail = {**detail, "stage": labeled_stage}
    if "total_progress_all_tasks" not in remote_detail:
        remote_detail["total_progress_all_tasks"] = (
            100.0 if stage == "complete" else remote_detail.get(
                "overall_progress",
                remote_detail.get("progress", remote_detail.get("actual_percent", 0)),
            )
        )
    _queue_remote_progress(remote_detail)


_CLI_PROGRESS_LOCK = threading.Lock()
_CLI_PROGRESS_PENDING: dict[str, Any] | None = None
_CLI_PROGRESS_THREAD: threading.Thread | None = None


def _remote_progress_worker() -> None:
    global _CLI_PROGRESS_PENDING, _CLI_PROGRESS_THREAD
    while True:
        with _CLI_PROGRESS_LOCK:
            event = _CLI_PROGRESS_PENDING
            _CLI_PROGRESS_PENDING = None
            if event is None:
                _CLI_PROGRESS_THREAD = None
                return
        if _CLI_PROGRESS_REPORTER is not None:
            _CLI_PROGRESS_REPORTER.report(event)


def _queue_remote_progress(event: dict[str, Any]) -> None:
    """Coalesce remote updates so network I/O never blocks scan workers."""

    global _CLI_PROGRESS_PENDING, _CLI_PROGRESS_THREAD
    with _CLI_PROGRESS_LOCK:
        _CLI_PROGRESS_PENDING = dict(event)
        if _CLI_PROGRESS_THREAD is None:
            _CLI_PROGRESS_THREAD = threading.Thread(
                target=_remote_progress_worker,
                name="armport-progress",
                daemon=True,
            )
            _CLI_PROGRESS_THREAD.start()


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def _at_least_two(value: str) -> int:
    parsed = int(value)
    if parsed < 2:
        raise argparse.ArgumentTypeError("must be at least 2")
    return parsed


def _translation_route(value: str) -> list[str]:
    route = [item.strip() for item in value.split(",") if item.strip()]
    if not route:
        raise argparse.ArgumentTypeError("must name at least one engine")
    if len(route) != len(set(route)):
        raise argparse.ArgumentTypeError("cannot contain duplicate engines")
    return route


if __name__ == "__main__":
    raise SystemExit(main())
