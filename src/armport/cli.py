"""Command-line interface. `armport run` is the primary workflow."""

from __future__ import annotations

import argparse
import json
import os
import re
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
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_json, write_jsonl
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
from .sr_boundary import (
    BoundaryImage,
    compile_prototype_proof,
    write_boundary_artifacts,
)
from .sr_contract import get_sr_contract
from .sr_forms import run_sr_form_census
from .sr_funnel import run_static_funnel
from .sr_function import run_sr_emit
from .sr_program import EmitLibrary
from .sr_image import SrGuestImageSpec, run_sr_image
from .sr_module import build_product_link_kit, load_product_module_inputs
from .sr_product import load_product_profile, product_image_bases
from .sr_project import init_sr_project, inspect_sr_project, list_sr_projects, load_sr_project
from .sr_qualify import run_sr_a4_pilot
from .sr_symbolizer import load_symbolizer_artifact, symbolize_pc
from .sr_support import c1_gate_report, derive_support_requirements, write_support_plan
from .sr_unsupported import (
    AddressRange,
    RuntimeUnsupportedDetector,
    runtime_unsupported_report,
    scan_unsupported_elf,
)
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
        "--pipelines",
        type=Path,
        help="SR pipeline directory (default: WORKSPACE/pipelines)",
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
    sr_funnel = sr_commands.add_parser('funnel', help='survey all imports, extracted code and SR forms without release admission')
    sr_funnel.add_argument('source', type=Path)
    sr_funnel.add_argument('--runtime-reference', type=Path, nargs=2,
                           metavar=('ARCHIVE', 'MATCHES'),
                           help='independently validate linked runtime bytes and relocations for extraction')
    sr_funnel.add_argument('--library')
    sr_funnel.add_argument('--accept-untranslated', default='', metavar='FUNCTIONS',
                           help='comma-separated symbols or 0x addresses the project may ship without')
    sr_funnel.add_argument('--workers', type=int, default=None,
                           help='parallel source decoders (default: available CPUs)')
    sr_funnel.add_argument('--compact-index', action='store_true',
                           help='publish optional mapped packet and census indexes')
    sr_funnel.add_argument('--cache-root', type=Path, default=Path('armport-workspace/cache/sr-static-stages'))
    sr_funnel.add_argument('-o', '--output-dir', type=Path, required=True)
    sr_project = sr_commands.add_parser("project", help="prepare and inspect isolated SR game inputs")
    project_commands = sr_project.add_subparsers(dest="project_command", required=True)
    for command in ("list", "show", "init", "inspect"):
        project = project_commands.add_parser(command)
        project.add_argument("--workspace", type=Path, default=Path("armport-workspace"))
        if command != "list":
            project.add_argument("id", help="explicit game ID; warband retains the original workspace")
        if command == "init":
            project.add_argument("--name")
            project.add_argument("--apk", type=Path)
            project.add_argument("--library", action="append", default=[], metavar="NAME:SOURCE")
            project.add_argument("--product-profile", type=Path)
        if command == "inspect":
            project.add_argument("--output", type=Path, help="save the compact static report")
    sr_compare = sr_commands.add_parser("trace-compare", help="offline per-thread SR-E2 divergence finder")
    sr_compare.add_argument("--plan", type=Path, required=True)
    sr_compare.add_argument("--reference", type=Path, required=True)
    sr_compare.add_argument("--candidate", type=Path, required=True)
    sr_compare.add_argument("--context", type=Path, help="trace-bound guest PC/backtrace sidecar")
    sr_compare.add_argument("--output-mask", type=Path, help="immutable paired-source nondeterministic output mask")
    sr_compare.add_argument("--require-context", action="store_true",
                            help="require production PC/backtrace evidence for every candidate call")
    sr_compare.add_argument("--thread-map", action="append", default=[], metavar="REF:SR")
    sr_compare.add_argument("--report", type=Path, required=True)
    sr_census = sr_commands.add_parser(
        "census", help="build the SR instruction-instance and form census"
    )
    sr_census.add_argument("source", type=Path, help="source ELF32 ARM image")
    sr_census.add_argument("packets", type=Path, help="accepted function packets")
    sr_census.add_argument("--library", required=True, help="source library label")
    sr_census.add_argument("-o", "--output-dir", type=Path, required=True)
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
    sr_emit = sr_commands.add_parser(
        "emit", help="emit and assemble one AArch64 file per guest function (SR-B1)"
    )
    sr_emit.add_argument(
        "--library",
        action="append",
        required=True,
        metavar="NAME:SOURCE:PACKETS:CENSUS[:OWNERSHIP]",
        help="library inputs; the image base comes from the SR contract",
    )
    sr_emit.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_emit.add_argument("--product-profile", type=Path,
                         help="explicit game image bases; omitted preserves the original Warband contract")
    sr_emit.add_argument("--workers", type=int, help="parallel assembler processes")
    sr_emit.add_argument("--emission-workers", type=int, default=min(4, os.cpu_count() or 1),
                         help="parallel function emission processes after discovery (default: up to 4)")
    sr_emit.add_argument(
        "--remote-progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="mirror best-effort progress remotely (default: enabled)",
    )
    sr_emit.add_argument(
        "--progress-server",
        default=None,
        help="best-effort remote progress base URL",
    )
    sr_emit.add_argument(
        "--build-id",
        dest="link_kit_build_id",
        help="emit the build-ID-bound offline symbolizer artifact into link-kit/",
    )
    sr_emit.add_argument(
        "--linked-image",
        action="append",
        default=[],
        metavar="NAME:ELF",
        help="final linked ELF used to rebase function-relative map offsets",
    )
    sr_emit.add_argument(
        "--diagnostic-map",
        action="store_true",
        help="retain the full per-instruction map in assembled objects",
    )
    sr_emit.add_argument(
        "--range-optimizer", dest="range_optimizer",
        choices=("v1", "v2"),
        help="apply the range-local SR-B4 post-processing pass",
    )
    sr_emit.add_argument(
        "--range-optimizer-size-gate-library", dest="range_optimizer_size_gate_library", action="append",
        help="predeclare the size cohort; supplied game libraries remain required (default: all)",
    )
    sr_emit.add_argument('--engine-lowering', choices=('region-v2',),
                         help='construct instruction-local or experimental region candidate; qualification required')
    sr_emit.add_argument('--engine-intrinsics', type=Path,
                         help='predeclared source-bound helper contracts for engine lowering')
    sr_emit.add_argument('--fp-status-liveness', choices=('eager', 'auto'), default='eager',
                         help='defer exact scalar status only with a decoded no-reader proof')
    sr_emit.add_argument('--vfp-alignment', choices=('strict', 'host'), default='strict',
                         help='host elides proved alignment checks with exact cold fallback; qualification required')
    sr_build = sr_commands.add_parser(
        "build", help="assemble the SR-C5 two-library product link kit"
    )
    sr_build.add_argument("config", type=Path, help="SR-C5 build-config JSON")
    sr_build.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_build.add_argument(
        "--remote-progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="mirror best-effort progress remotely (default: enabled)",
    )
    sr_build.add_argument(
        "--progress-server",
        default=None,
        help="best-effort remote progress base URL",
    )
    sr_symbolize = sr_commands.add_parser(
        "symbolize", help="resolve a product trap PC with a link-kit map (SR-C7)"
    )
    sr_symbolize.add_argument("--map", dest="map_path", type=Path)
    sr_symbolize.add_argument("--map-dir", type=Path)
    sr_symbolize.add_argument("--build-id")
    sr_symbolize.add_argument("--library")
    sr_symbolize.add_argument("--pc", type=lambda value: int(value, 0))
    sr_symbolize.add_argument("--load-base", type=lambda value: int(value, 0), default=0)
    sr_symbolize.add_argument("--guest-lr", type=lambda value: int(value, 0),
                              help="guest return address for a native thunk report")
    sr_symbolize.add_argument(
        "--input", type=Path,
        help="fatal log or trap report; accepts library= and host-offset= fields",
    )
    sr_hook_map = sr_commands.add_parser(
        "hook-map", help="map ARM32 hook offsets to recompiled entries per build ID (SR-M1)"
    )
    sr_hook_map.add_argument("--emit-library", type=Path, required=True,
                             help="SR-B1 library directory (entries.jsonl)")
    sr_hook_map.add_argument("--linked", type=Path, required=True,
                             help="linked library carrying the sr_f_* symbols")
    sr_hook_map.add_argument("--build-id", required=True)
    sr_hook_map.add_argument("-o", "--output", type=Path, required=True)
    sr_image = sr_commands.add_parser(
        "image", help="plan or prelink fixed-address ARM32 guest images (SR-C2)"
    )
    sr_image.add_argument(
        "--image",
        action="append",
        required=True,
        metavar="NAME:SOURCE:BASE",
        help="guest image and fixed base (BASE accepts 0x notation)",
    )
    sr_image.add_argument("--boundary-ledger", type=Path)
    sr_image.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_image.add_argument(
        "--remote-progress",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="mirror best-effort progress remotely (default: enabled)",
    )
    sr_image.add_argument(
        "--progress-server",
        default=None,
        help="best-effort remote progress base URL",
    )
    sr_qualify = sr_commands.add_parser(
        "qualify-pilot", help="run the SR-A4 orchestrator over the frozen A3 pilot"
    )
    sr_qualify.add_argument("--endpoint", required=True)
    sr_qualify.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    sr_qualify.add_argument("--census", type=Path, required=True)
    sr_qualify.add_argument("--cache", type=Path, required=True)
    sr_qualify.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_boundary = sr_commands.add_parser(
        "boundary", help="build the complete SR-D1 boundary ledger and prototype proof"
    )
    sr_boundary.add_argument(
        "--image", action="append", required=True, metavar="NAME:SOURCE",
        help="guest image whose imports are boundary-ledger inputs",
    )
    sr_boundary.add_argument("-o", "--output", type=Path, required=True)
    sr_boundary.add_argument("--proof-output", type=Path, required=True)
    sr_boundary.add_argument("--gate-output", type=Path)
    sr_boundary.add_argument("--guest-api", type=_positive_int, default=15)
    sr_boundary.add_argument("--host-api", type=_positive_int, default=24)
    sr_boundary.add_argument("--guest-compiler", type=Path)
    sr_boundary.add_argument("--host-compiler", type=Path)
    sr_boundary.add_argument(
        "--ndk-root", type=Path,
        help="NDK r23 root; uses its base clang with explicit API-bearing targets",
    )
    sr_g2 = sr_commands.add_parser(
        "unsupported-scan", help="fail-closed SR-G2 ELF and runtime feature detection"
    )
    sr_g2.add_argument("elf", type=Path, nargs="+")
    sr_g2.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_g2.add_argument(
        "--owned-ranges", type=Path,
        help=(
            "JSON object with executable_ranges and owned_entries arrays; "
            "optional elf_owned_entries maps image basenames to relative ranges"
        ),
    )
    sr_g2.add_argument("--runtime-events", type=Path, help="optional runtime event JSONL")
    sr_g2.add_argument("--translated-image", action="append", default=[])
    sr_support_plan = sr_commands.add_parser(
        "support-plan",
        help="derive the SR-C1 support-image export set from the boundary ledger",
    )
    sr_support_plan.add_argument("--boundary-ledger", type=Path, required=True)
    sr_support_plan.add_argument(
        "--image", action="append", required=True, metavar="NAME:SOURCE",
        help="product guest image named as in the ledger sources",
    )
    sr_support_plan.add_argument("-o", "--output-dir", type=Path, required=True)
    sr_support_gate = sr_commands.add_parser(
        "support-gate", help="aggregate the SR-C1 gate from its component artifacts"
    )
    sr_support_gate.add_argument("--build-report", type=Path, required=True)
    sr_support_gate.add_argument("--equivalence-report", type=Path)
    sr_support_gate.add_argument("--ownership", type=Path,
                                 help="executable-ownership.json of the support-image scan")
    sr_support_gate.add_argument("--census", type=Path, help="census-summary.json")
    sr_support_gate.add_argument("--f-tier", type=Path, help="sr-a9-summary.json")
    sr_support_gate.add_argument("--structural", type=Path, help="sr-b2-summary.json")
    sr_support_gate.add_argument("-o", "--output", type=Path, required=True)
    return parser


def _emit_library_spec(value: str, image_bases: dict[str, int] | None = None) -> "EmitLibrary":
    parts = value.split(":")
    if len(parts) not in {4, 5} or not all(parts):
        raise InputError(f"SR_EMIT_LIBRARY: expected NAME:SOURCE:PACKETS:CENSUS[:OWNERSHIP]: {value}")
    images = (dict(image_bases) if image_bases is not None
              else product_image_bases(load_product_profile()))
    if "sr_guest_support" in images:
        images["libsr_guest_support.so"] = images["sr_guest_support"]
    if parts[0] not in images:
        raise InputError(f"SR_EMIT_LIBRARY: library has no product image base: {parts[0]}")
    return EmitLibrary(
        name=parts[0],
        source=Path(parts[1]),
        packets=Path(parts[2]),
        census=Path(parts[3]),
        image_base=int(images[parts[0]]),
        executable_ownership=Path(parts[4]) if len(parts) == 5 else None,
    )


def _sr_linked_images(values: list[str]) -> dict[str, Path]:
    result: dict[str, Path] = {}
    for value in values:
        name, separator, image = value.partition(":")
        if not separator or not name or not image or name in result:
            raise InputError(f"SR_C7_LINK: expected unique NAME:ELF: {value}")
        result[name] = Path(image)
    return result


def _sr_image_spec(value: str) -> SrGuestImageSpec:
    parts = value.split(":", 2)
    if len(parts) != 3 or not all(parts):
        raise InputError(f"SR_IMAGE_SPEC: expected NAME:SOURCE:BASE: {value}")
    try:
        base = int(parts[2], 0)
    except ValueError as failure:
        raise InputError(f"SR_IMAGE_SPEC: invalid guest base: {parts[2]}") from failure
    return SrGuestImageSpec(parts[0], Path(parts[1]), base)


def _sr_boundary_image(value: str) -> BoundaryImage:
    parts = value.split(":", 1)
    if len(parts) != 2 or not all(parts):
        raise InputError(f"SR_BOUNDARY_IMAGE: expected NAME:SOURCE: {value}")
    return BoundaryImage(parts[0], Path(parts[1]))


def _sr_g2_ranges(
    path: Path | None,
) -> tuple[list[AddressRange], list[AddressRange], dict[str, list[AddressRange]]]:
    if path is None:
        return [], [], {}
    value = read_json(path)
    if "ranges" in value:
        if set(value) != {"ranges"}:
            raise InputError("SR_G2_RANGE: legacy ranges cannot be mixed with named sets")
        ranges = _sr_g2_range_list(value["ranges"], "ranges")
        return ranges, ranges, {"*": ranges}
    required = {"executable_ranges", "owned_entries"}
    keys = frozenset(value)
    if keys not in {frozenset(required), frozenset({*required, "elf_owned_entries"})}:
        raise InputError(
            "SR_G2_RANGE: expected executable_ranges, owned_entries, and optional "
            "elf_owned_entries"
        )
    static_ranges: dict[str, list[AddressRange]] = {}
    static_value = value.get("elf_owned_entries", {})
    if not isinstance(static_value, dict):
        raise InputError("SR_G2_RANGE: elf_owned_entries must be an object")
    for image, records in static_value.items():
        if not isinstance(image, str) or not image or Path(image).name != image:
            raise InputError("SR_G2_RANGE: invalid elf_owned_entries image name")
        static_ranges[image] = _sr_g2_range_list(
            records, f"elf_owned_entries[{image}]"
        )
    return (
        _sr_g2_range_list(value["executable_ranges"], "executable_ranges"),
        _sr_g2_range_list(value["owned_entries"], "owned_entries"),
        static_ranges,
    )


def _sr_g2_range_list(value: Any, name: str) -> list[AddressRange]:
    if not isinstance(value, list):
        raise InputError(f"SR_G2_RANGE: {name} must be a list")
    result: list[AddressRange] = []
    try:
        for record in value:
            if not isinstance(record, dict):
                raise TypeError
            result.append(AddressRange(
                _sr_g2_address(record["start"]),
                _sr_g2_address(record["end"]),
                record["label"],
                record.get("isa", "BOTH"),
            ))
    except (KeyError, TypeError, ValueError) as failure:
        raise InputError(f"SR_G2_RANGE: malformed {name} range") from failure
    return result


def _sr_g2_address(value: Any) -> int:
    if isinstance(value, bool):
        raise TypeError
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value, 0)
    raise TypeError


def _sr_symbolize_field(text: str, field: str) -> str | None:
    match = re.search(rf"(?:^|\s){re.escape(field)}=([^\s]+)", text)
    return None if match is None else match.group(1)


def _sr_symbolize_int(value: str, field: str) -> int:
    if value == "unknown":
        raise InputError(f"SR_C7_SYMBOLIZE: {field} is unknown")
    try:
        return int(value, 0)
    except ValueError as failure:
        raise InputError(f"SR_C7_SYMBOLIZE: invalid {field}: {value}") from failure


def _sr_symbolize(args: argparse.Namespace) -> int:
    text = ""
    if args.input is not None:
        try:
            text = args.input.read_text(encoding="utf-8")
        except OSError as failure:
            raise InputError(f"SR_C7_SYMBOLIZE: cannot read input: {args.input}") from failure

    build_id = args.build_id or _sr_symbolize_field(text, "build-id")
    map_path = args.map_path
    if map_path is None:
        if args.map_dir is None or not build_id:
            raise InputError("SR_C7_SYMBOLIZE: provide --map or --map-dir with --build-id")
        map_path = args.map_dir / f"sr-map-{build_id}.json.gz"
    artifact = load_symbolizer_artifact(map_path)
    if build_id is not None and artifact.get("build_id") != build_id:
        raise InputError("SR_C7_SYMBOLIZE: requested build ID does not match the map")

    frames: list[tuple[str, int, bool]] = []
    if text:
        for line in text.splitlines():
            offset = _sr_symbolize_field(line, "host-offset")
            if offset is None:
                continue
            library = args.library or _sr_symbolize_field(line, "library")
            if not library:
                raise InputError("SR_C7_SYMBOLIZE: trap input has no library")
            runtime_offset = "SR-REPORT" in line
            try:
                pc = int(offset, 16) if runtime_offset else _sr_symbolize_int(offset, "host offset")
            except ValueError as failure:
                raise InputError("SR_C7_SYMBOLIZE: invalid runtime host offset") from failure
            frames.append((library, pc, runtime_offset))
    elif args.pc is not None:
        if not args.library:
            raise InputError("SR_C7_SYMBOLIZE: --library is required with --pc")
        frames.append((args.library, args.pc, False))
    else:
        raise InputError("SR_C7_SYMBOLIZE: provide --pc or --input")

    results = [
        symbolize_pc(
            artifact,
            library=library,
            pc=pc,
            load_base=args.load_base,
            runtime_anchor_relative=runtime_offset,
            guest_lr=args.guest_lr,
        )
        for library, pc, runtime_offset in frames
    ]
    if len(results) == 1:
        print(json.dumps(results[0], sort_keys=True))
    else:
        print(json.dumps({"schema": "armport_sr_symbolized_trace_v1", "frames": results},
                         sort_keys=True))
    return EXIT_SUCCESS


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
                pipelines=args.pipelines,
            )
            return EXIT_SUCCESS
        if args.command == "sr":
            if args.sr_command == 'funnel':
                result = run_static_funnel(args.source, args.output_dir, library=args.library,
                                           workers=args.workers, cache_root=args.cache_root,
                                           compact_index=args.compact_index,
                                           accepted_untranslated=tuple(
                                               filter(None, args.accept_untranslated.split(','))),
                                           runtime_reference=(tuple(args.runtime_reference)
                                                              if args.runtime_reference else None))
                imports, pcs = result['imports'], result['census']['counts']
                print(f"sr-funnel decision={result['decision']} "
                      f"imports={imports['accounted_imports']}/{imports['total_imports']} "
                      f"undeclared={imports['undeclared_imports']} "
                      f"pcs={pcs['mapped_pcs']}/{pcs['census_pcs']} "
                      f"forms={pcs['forms']} exact_pc_promotion=UNMEASURED")
                return EXIT_SUCCESS
            if args.sr_command == "project":
                if args.project_command == "list":
                    for project in list_sr_projects(args.workspace):
                        print(f"sr-project id={project['id']} name={project['name']} status={project['status']}")
                    return EXIT_SUCCESS
                if args.project_command == "init":
                    sources = {}
                    for specification in args.library:
                        label, separator, source = specification.partition(":")
                        if not separator or not source or label in sources:
                            raise InputError("SR_PROJECT: expected unique NAME:SOURCE libraries")
                        sources[label] = Path(source)
                    reporter = ProgressReporter(script_name="sr-project-intake")
                    project = init_sr_project(args.workspace, args.id, name=args.name, apk=args.apk,
                        sources=sources, product_profile=args.product_profile,
                        progress_callback=reporter.report)
                else:
                    project = load_sr_project(args.workspace, args.id)
                if args.project_command == "inspect":
                    reporter = ProgressReporter(script_name="sr-project-inspect")
                    result = inspect_sr_project(project, progress_callback=reporter.report)
                    if args.output:
                        write_json(args.output, result)
                    reasons = ",".join(f"{code}:{count}" for code, count in result['reasons'].items()) or "none"
                    print(f"sr-project id={args.id} decision={result['decision']} sources={result['sources']} "
                          f"reasons={reasons} qualification=REQUIRED")
                    return EXIT_INCOMPLETE if result['decision'] == "BLOCKED" else EXIT_SUCCESS
                for key in ("id", "name", "status", "root", "inputs", "configs", "runs", "cache",
                            "product_profile", "build_script"):
                    print(f"{key}={project.get(key) or 'unconfigured'}")
                print(f"sources={len(project['sources'])}")
                return EXIT_SUCCESS
            if args.sr_command == "support-plan":
                if args.output_dir.exists() and any(args.output_dir.iterdir()):
                    raise InputError(
                        f"SR_SUPPORT_OUTPUT: output namespace is not empty: {args.output_dir}"
                    )
                images = dict(
                    (item.name, item.path)
                    for item in (_sr_boundary_image(value) for value in args.image)
                )
                requirements = derive_support_requirements(
                    read_json(args.boundary_ledger), images,
                )
                write_support_plan(requirements, args.output_dir)
                print(
                    f"sr-support-plan decision=PASS required={len(requirements.symbols)} "
                    f"images={len(requirements.product_images)}"
                )
                return EXIT_SUCCESS
            if args.sr_command == "support-gate":
                if args.output.exists():
                    raise InputError(f"SR_SUPPORT_OUTPUT: gate report exists: {args.output}")
                report = c1_gate_report(
                    build_report=read_json(args.build_report),
                    equivalence_report=(
                        None if args.equivalence_report is None
                        else read_json(args.equivalence_report)
                    ),
                    ownership=None if args.ownership is None else read_json(args.ownership),
                    census_summary=None if args.census is None else read_json(args.census),
                    f_tier_summary=(
                        None if args.f_tier is None else read_json(args.f_tier)
                    ),
                    structural_summary=(
                        None if args.structural is None else read_json(args.structural)
                    ),
                )
                write_json(args.output, report)
                components = " ".join(
                    f"{name}={item['status']}" for name, item in report["components"].items()
                )
                print(f"sr-support-gate decision={report['decision']} {components}")
                return EXIT_SUCCESS if report["decision"] != "FAIL" else EXIT_INCOMPLETE
            if args.sr_command == "boundary":
                report = write_boundary_artifacts(
                    [_sr_boundary_image(value) for value in args.image],
                    args.output,
                    args.proof_output,
                    guest_api=args.guest_api,
                    host_api=args.host_api,
                )
                proof_decision = "GENERATED"
                if args.ndk_root is not None and (
                    args.guest_compiler is not None or args.host_compiler is not None
                ):
                    raise InputError(
                        "SR_BOUNDARY_PROOF: --ndk-root and explicit compilers are exclusive"
                    )
                guest_target = None
                host_target = None
                sysroot = None
                if args.ndk_root is not None:
                    toolchain = args.ndk_root / "toolchains/llvm/prebuilt/linux-aarch64"
                    args.guest_compiler = toolchain / "bin/clang"
                    args.host_compiler = toolchain / "bin/clang"
                    guest_target = f"armv7a-linux-androideabi{args.guest_api}"
                    host_target = f"aarch64-linux-android{args.host_api}"
                    sysroot = toolchain / "sysroot"
                if (args.guest_compiler is None) != (args.host_compiler is None):
                    raise InputError(
                        "SR_BOUNDARY_PROOF: guest and host compilers must be supplied together"
                    )
                if args.guest_compiler is not None:
                    compile_prototype_proof(
                        args.proof_output,
                        guest_compiler=args.guest_compiler,
                        host_compiler=args.host_compiler,
                        guest_target=guest_target,
                        host_target=host_target,
                        sysroot=sysroot,
                    )
                    proof_decision = "PASS"
                if args.gate_output is not None:
                    write_json(args.gate_output, {"decision": "PASS", "compile": proof_decision})
                summary = report["summary"]
                imports = summary["kind_counts"].get("import", 0)
                print(
                    f"sr-boundary decision=PASS imports={imports} "
                    f"entries={summary['entries']} proofs="
                    f"{summary['prototype_proof_counts'].get('assignment', 0)} "
                    f"unimplemented={summary['import_unimplemented']} "
                    f"compile={proof_decision}"
                )
                return EXIT_SUCCESS
            if args.sr_command == "unsupported-scan":
                executable_ranges, owned_entries, static_owned = _sr_g2_ranges(
                    args.owned_ranges
                )
                if args.output_dir.exists() and not args.output_dir.is_dir():
                    raise InputError(
                        f"SR_G2_OUTPUT: output path is not a directory: {args.output_dir}"
                    )
                if args.output_dir.exists() and any(args.output_dir.iterdir()):
                    raise InputError(
                        f"SR_G2_OUTPUT: output namespace is not empty: {args.output_dir}"
                    )
                names = [source.name for source in args.elf]
                if len(names) != len(set(names)):
                    raise InputError("SR_G2_OUTPUT: input basenames are not unique")
                unknown_static = set(static_owned) - set(names) - {"*"}
                if unknown_static:
                    raise InputError(
                        "SR_G2_RANGE: elf_owned_entries names an input not being scanned"
                    )
                reports = [
                    scan_unsupported_elf(
                        source,
                        owned_code=static_owned.get(
                            source.name, static_owned.get("*", [])
                        ),
                    )
                    for source in args.elf
                ]
                runtime_report = None
                if args.runtime_events is not None:
                    if not args.runtime_events.is_file():
                        raise InputError(
                            f"SR_G2_RUNTIME: event stream does not exist: {args.runtime_events}"
                        )
                    translated = args.translated_image or names
                    detector = RuntimeUnsupportedDetector(
                        translated_images=translated,
                        executable_ranges=executable_ranges,
                        owned_entries=owned_entries,
                    )
                    event_source_id = sha256_file(args.runtime_events)
                    runtime_report = runtime_unsupported_report(
                        detector,
                        read_jsonl(args.runtime_events),
                        source=args.runtime_events.name,
                        source_sha256=event_source_id,
                    )
                    if sha256_file(args.runtime_events) != event_source_id:
                        raise InputError("SR_G2_RUNTIME: event stream changed during scan")
                args.output_dir.mkdir(parents=True, exist_ok=True)
                for source, report in zip(args.elf, reports, strict=True):
                    write_json(args.output_dir / f"{source.name}.unsupported.json", report)
                if runtime_report is not None:
                    write_json(
                        args.output_dir / "runtime-unsupported.json", runtime_report
                    )
                decisions = [item["decision"] for item in reports]
                if runtime_report is not None:
                    decisions.append(runtime_report["decision"])
                decision = (
                    "TRAP_REQUIRED" if "TRAP_REQUIRED" in decisions
                    else "RUNTIME_GUARD_REQUIRED"
                    if "RUNTIME_GUARD_REQUIRED" in decisions
                    else "PASS"
                )
                static_count = sum(len(item["findings"]) for item in reports)
                runtime_count = (
                    0 if runtime_report is None else len(runtime_report["findings"])
                )
                guard_count = len({
                    guard for report in reports for guard in report["runtime_guards"]
                })
                print(
                    f"sr-unsupported decision={decision} images={len(reports)} "
                    f"static_findings={static_count} runtime_findings={runtime_count} "
                    f"guards={guard_count}"
                )
                return EXIT_SUCCESS if decision == "PASS" else EXIT_INCOMPLETE
            if args.sr_command == "emit":
                profile = load_product_profile(args.product_profile) if args.product_profile else None
                image_bases = product_image_bases(profile) if profile is not None else None
                libraries = [_emit_library_spec(value, image_bases) for value in args.library]
                intrinsic_contracts = None
                if args.engine_intrinsics is not None:
                    if args.engine_lowering is None:
                        raise InputError('SR_ENGINE_INTRINSIC: --engine-lowering is required')
                    from .sr_engine_intrinsics import load_intrinsic_contracts
                    intrinsic_contracts = load_intrinsic_contracts(args.engine_intrinsics,
                        {library.name: library for library in libraries})
                reporter = (
                    ProgressReporter(script_name="sr-emit", server=args.progress_server)
                    if args.remote_progress else None
                )
                report = run_sr_emit(
                    libraries,
                    args.output_dir,
                    workers=args.workers,
                    emission_workers=args.emission_workers,
                    link_kit_build_id=args.link_kit_build_id,
                    linked_images=_sr_linked_images(args.linked_image),
                    diagnostic_map=args.diagnostic_map,
                    range_optimizer_version=args.range_optimizer,
                    range_optimizer_size_gate_libraries=args.range_optimizer_size_gate_library,
                    engine_lowering_version=args.engine_lowering,
                    fp_status_liveness=args.fp_status_liveness,
                    vfp_alignment=args.vfp_alignment,
                    product_profile=profile,
                    engine_intrinsic_contracts=intrinsic_contracts,
                    progress_callback=None if reporter is None else reporter.report,
                )
                for item in report["libraries"]:
                    print(
                        f"sr-emit library={item['library']} decision={item['decision']} "
                        f"functions={item['functions']} pcs={item['mapped_pcs']}/"
                        f"{item['packet_pcs']} assembled={item['assembly']['assembled']} "
                        f"failures={item['assembly']['failures']}"
                    )
                    if "range_optimizer" in item:
                        gate = item["range_optimizer"]["top_five_gate"]
                        promotion = item["range_optimizer"]["promotion"]
                        print(
                            f"sr-b4 library={item['library']} gate={gate['decision']} "
                            f"required={item['range_optimizer'].get('size_gate_required', True)} "
                            f"exact_pc={promotion['exact_pcs']}/"
                            f"{promotion['exact_pc_denominator']} "
                            f"top_five_average={gate['average_after']:.3f}"
                        )
                if "symbolizer" in report:
                    item = report["symbolizer"]
                    print(
                        f"sr-c7-symbolizer decision={item['decision']} "
                        f"libraries={item['libraries']} functions={item['functions']} "
                        f"instructions={item['instructions']} "
                        f"product_instruction_map={item['product_instruction_map']}"
                    )
                return EXIT_SUCCESS if report["decision"] == "PASS" else EXIT_INCOMPLETE
            if args.sr_command == "build":
                reporter = (
                    ProgressReporter(script_name="sr-c5-build", server=args.progress_server)
                    if args.remote_progress else None
                )
                report = build_product_link_kit(
                    load_product_module_inputs(args.config),
                    args.output_dir,
                    progress_callback=None if reporter is None else reporter.report,
                )
                functions = sum(int(value) for value in report["translated_objects"].values())
                dispatch = sum(int(value["dispatch"]) for value in report["tables"].values())
                trampolines = sum(int(value) for value in report["trampoline_slots"].values())
                print(
                    f"sr-c5-assembly decision=PASS libraries={len(report['libraries'])} "
                    f"functions={functions} dispatch={dispatch} trampolines={trampolines} "
                    f"thunk_mode={report['thunk_mode']} linux={report['linux']['decision']}"
                )
                return EXIT_SUCCESS
            if args.sr_command == "symbolize":
                return _sr_symbolize(args)
            if args.sr_command == "trace-compare":
                from .sr_replay import compare_traces

                mapping = None
                if args.thread_map:
                    mapping = {}
                    for item in args.thread_map:
                        try:
                            ref, candidate = map(int, item.split(":"))
                        except ValueError as exc:
                            raise InputError("SR_E2_THREADS: expected REF:SR") from exc
                        if ref in mapping:
                            raise InputError("SR_E2_THREADS: duplicate reference thread")
                        mapping[ref] = candidate
                report = compare_traces(args.plan, args.reference, args.candidate,
                                        thread_map=mapping, context_path=args.context,
                                        require_context=args.require_context, output_mask_path=args.output_mask)
                write_json(args.report, report)
                first = report["first_divergence"]
                print(f"sr-e2-compare decision={report['decision']} "
                      f"matched={report['matched_records']}/{report['reference_records']} "
                      f"threads={report['thread_count']}")
                if first is not None:
                    pc = "unknown" if first["guest_pc"] is None else f"0x{first['guest_pc']:08x}"
                    frames = ",".join(f"0x{p:08x}" for p in first["guest_backtrace"]) or "unavailable"
                    print(f"first-divergence thread={first['candidate_thread']} "
                          f"sequence={first['sequence']} reason={first['reason']} "
                          f"guest_pc={pc} backtrace={frames}")
                return EXIT_SUCCESS if report["decision"] == "PASS" else EXIT_INCOMPLETE
            if args.sr_command == "hook-map":
                from .sr_hook import build_hook_map

                hook_map = build_hook_map(args.emit_library, args.linked,
                                          build_id=args.build_id)
                write_json(args.output, hook_map)
                print(f"sr-hook-map library={hook_map['library']} "
                      f"entries={hook_map['entries']} build_id={hook_map['build_id']}")
                return EXIT_SUCCESS
            if args.sr_command == "image":
                reporter = (
                    ProgressReporter(script_name="sr-image", server=args.progress_server)
                    if args.remote_progress else None
                )
                report = run_sr_image(
                    [_sr_image_spec(value) for value in args.image],
                    args.output_dir,
                    boundary_ledger=args.boundary_ledger,
                    progress_callback=None if reporter is None else reporter.report,
                )
                plan = report["plan"]
                print(
                    f"sr-image decision={report['decision']} images={plan['images']} "
                    f"relocations={plan['relocations']} "
                    f"required_symbols={plan['required_boundary_symbols']}"
                )
                return (
                    EXIT_SUCCESS if report["decision"] == "PASS" else EXIT_INCOMPLETE
                )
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
