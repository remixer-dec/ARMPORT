#!/usr/bin/env python3
"""Validate SR-A5 through SR-A8 and publish the exact-PC SR-A9 F-tier."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_product import LEGACY_PROFILE, load_product_profile, product_image_bases
from armport.progress_reporting import ProgressReporter
from armport.sr_f_tier import build_publication_plans, publish_f_tier
from armport.sr_function import EmitLibrary




def _binding(value: str) -> tuple[str, Path]:
    name, separator, path = value.partition("=")
    if not separator or not name or not path:
        raise argparse.ArgumentTypeError("binding must be NAME=PATH")
    return name, Path(path)


def _bindings(
    parser: argparse.ArgumentParser,
    values: list[tuple[str, Path]],
    label: str,
) -> dict[str, Path]:
    result = dict(values)
    if len(result) != len(values):
        parser.error(f"duplicate {label} binding")
    return result


def _link_base(value: str) -> tuple[str, int]:
    library, separator, address = value.partition("=")
    if not separator or not library or not address:
        raise argparse.ArgumentTypeError("link base must be LIBRARY=ADDRESS")
    return library, int(address, 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--bindings-precheck", action="store_true",
                        help="validate the planned A5–A8 bindings before any device work")
    parser.add_argument("--independent-control-baseline", action="store_true",
                        help="match A8's independent baseline, including when omitted")
    parser.add_argument("--baseline-census", type=Path, action="append", help="preserve the frozen qualification IDs and seeds")
    parser.add_argument("--control-baseline-census", type=Path, action="append",
                        help="A8-specific frozen ordering, matching its campaign")
    publication_bindings = ("campaign", "source", "packets", "ownership", "exact-pcs")
    for name in publication_bindings:
        parser.add_argument(f"--{name}", type=_binding, action="append")
    parser.add_argument("--p3-ir", type=Path, action="append", default=[])
    parser.add_argument(
        "--link-base", type=_link_base, action="append", default=[], metavar="LIB=ADDR",
        help="the link base the A5-A8 campaigns relocated this library with",
    )
    parser.add_argument("--range-optimizer", dest="range_optimizer", choices=("v1", "v2"))
    parser.add_argument(
        "--product-profile", type=Path,
        help="take guest bases from this profile (default: the bundled product profile)",
    )
    parser.add_argument(
        "--workers", type=int,
        help="exact-PC publication workers (default: up to 4 host CPUs)",
    )
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--progress-server",
        default=None,
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    args = parser.parse_args()
    if not args.bindings_precheck:
        missing = [f"--{name}" for name in publication_bindings
                   if not getattr(args, name.replace("-", "_"))]
        if missing:
            parser.error("the following arguments are required: " + ", ".join(missing))
    reporter = ProgressReporter(
        script_name="sr-f-tier-publish", server=args.progress_server,
    ) if args.remote_progress else None
    if args.bindings_precheck:
        if args.output_dir.exists():
            raise InputError("SR_A9_OUTPUT: fresh precheck namespace required")

        def report(count):
            if reporter:
                reporter.report(stage="bindings-precheck", phase=f"{count}/4 plans validated",
                                progress=25 * count)

        report(0)
        plans = build_publication_plans(
            args.census, baseline_censuses=args.baseline_census,
            control_baseline_censuses=args.control_baseline_census,
            independent_control_baseline=args.independent_control_baseline,
            link_address_bias=dict(args.link_base), after_family=report,
        )
        args.output_dir.mkdir()
        write_json(args.output_dir / "bindings-summary.json", {
            "decision": "PASS",
            "families": {family: len(plan.cases) for family, plan in zip(("a5", "a6", "a7", "a8"), plans)},
        })
        print("bindings-precheck=PASS families=4")
        return 0
    campaigns = _bindings(parser, args.campaign, "campaign")
    sources = _bindings(parser, args.source, "source")
    packets = _bindings(parser, args.packets, "packets")
    ownership = _bindings(parser, args.ownership, "ownership")
    exact_pcs = _bindings(parser, args.exact_pcs, "exact-PC")
    names = set(sources)
    if not names or set(packets) != names or set(ownership) != names:
        parser.error("source, packets, and ownership must bind the same non-empty library set")
    bases = product_image_bases(load_product_profile(args.product_profile or LEGACY_PROFILE))
    if not names <= set(bases):
        parser.error("a requested library has no guest base in the product profile")
    census_by_library = {
        str(next(read_jsonl(path))["library"]): path for path in args.census
    }
    if set(census_by_library) != names or len(census_by_library) != len(args.census):
        parser.error("census must bind every requested library exactly once")
    libraries = {
        name: EmitLibrary(
            name=name,
            source=sources[name],
            packets=packets[name],
            census=census_by_library[name],
            image_base=bases[name],
            executable_ownership=ownership[name],
        )
        for name in sorted(names)
    }
    report = publish_f_tier(
        censuses=args.census,
        campaigns=campaigns,
        libraries=libraries,
        exact_scopes=exact_pcs,
        output_dir=args.output_dir,
        p3_ir=tuple(args.p3_ir),
        range_optimizer_version=args.range_optimizer,
        progress_callback=None if reporter is None else reporter.report,
        workers=args.workers,
        baseline_censuses=args.baseline_census,
        control_baseline_censuses=args.control_baseline_census,
        independent_control_baseline=args.independent_control_baseline,
        link_address_bias=dict(args.link_base),
    )
    exact = report["exact_pc"]
    print(
        f"sr-a9={report['decision']} instances={report['instances']} "
        f"exact_pc={exact['published_pcs']}/{exact['scope_pcs']} "
        f"f_tier={report['f_tier_exact_pcs']} "
        f"qualified={report['qualified_exact_pcs']} "
        f"waived={report['waived_exact_pcs']} "
        f"traps={report['trap_gate']['exact_pcs']}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
