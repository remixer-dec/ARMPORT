"""Command-line interface. `armport run` is the primary workflow."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .analyze import analyze_functions, load_prototypes
from .config import LoadedRunConfig, load_run_config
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
from .pipeline import RunOptions, run_pipeline
from .provider import CommandProvider, HttpJsonProvider, ModelProvider, RecordingProvider
from .release import command_identity
from .translate import translate_functions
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
    run.add_argument("--jobs", type=_positive_int)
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

    scan = commands.add_parser("scan", help="strictly extract one ARMv7 ELF")
    scan.add_argument("elf", type=Path)
    scan.add_argument("-o", "--output-dir", type=Path, required=True)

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
    translate.add_argument("--jobs", type=_positive_int, default=1)
    translate.add_argument("--force", action="store_true")
    _add_provider_options(translate, required=True)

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

    provider, provider_identity = _run_provider(args, loaded)
    output = option("output_dir", Path("armport-out") / args.elf.stem)
    return run_pipeline(
        RunOptions(
            input_elf=args.elf,
            output_dir=output,
            provider=provider,
            prototypes_path=option("prototypes", None),
            approved_layouts_path=option("layouts", None),
            target_style=option("target_style", "unknown_production"),
            jobs=option("jobs", 1),
            max_instructions=option("max_instructions", 1500),
            assembler_command=option("assembler", None),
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
    functions, rejected = scan_elf(args.elf)
    module_plan = plan_module_reconstruction(args.elf, inventory, functions)
    inventory["eligibility"] = assess_module_eligibility(
        inventory, functions, rejected, module_plan
    )
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_json(args.output_dir / "module_inventory.json", inventory)
    write_json(args.output_dir / "module_plan.json", module_plan)
    write_jsonl(args.output_dir / "functions.jsonl", functions)
    write_jsonl(args.output_dir / "rejected_decode.jsonl", rejected)
    return {
        "functions": len(functions),
        "rejected_decode": len(rejected),
        "module_eligibility": inventory["eligibility"]["status"],
        "module_blockers": inventory["eligibility"]["counts"]["blockers"],
        "module_reconstruction": module_plan["status"],
        "output_dir": str(args.output_dir),
    }


def _analyze(args: argparse.Namespace) -> dict[str, Any]:
    packets = list(read_jsonl(args.functions))
    analyzed, context, candidates = analyze_functions(
        packets,
        prototypes=load_prototypes(args.prototypes),
        inventory=read_json(args.inventory) if args.inventory else None,
        max_instructions=args.max_instructions,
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
    provider = _provider_from_args(args, required=True)
    packets = list(read_jsonl(args.functions))
    context = read_json(args.context)
    candidates = read_json(args.layout_candidates)
    if args.layouts:
        frozen = validate_and_freeze_layouts(read_json(args.layouts), candidates)
    else:
        frozen = plan_layouts(
            provider=provider,
            candidates=candidates,
            module_context=context,
            functions=packets,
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
        jobs=args.jobs,
        force=args.force,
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
    args: argparse.Namespace, loaded: LoadedRunConfig | None
) -> tuple[ModelProvider, dict[str, Any]]:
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
        raise ProviderError(
            "a model provider is required in --config or on the command line"
        )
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
        "sysroot",
        "target",
        "target_style",
        "validation_command",
        "validation_suite",
        "validation_timeout",
    }
    return sorted(
        name for name in names if getattr(args, name, None) is not None
    )


def _print_progress(stage: str, detail: dict[str, Any]) -> None:
    print(
        json.dumps({"stage": stage, **detail}, sort_keys=True),
        file=sys.stderr,
        flush=True,
    )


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


if __name__ == "__main__":
    raise SystemExit(main())
