#!/usr/bin/env python3
"""Validate SR-A5 through SR-A8 and publish the exact-PC SR-A9 F-tier."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from armport.io import read_json, read_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_f_tier import publish_f_tier
from armport.sr_function import EmitLibrary


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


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
    parser.add_argument("--baseline-census", type=Path, action="append", help="preserve the frozen qualification IDs and seeds")
    parser.add_argument("--control-baseline-census", type=Path, action="append",
                        help="A8-specific frozen ordering, matching its campaign")
    parser.add_argument("--campaign", type=_binding, action="append", required=True)
    parser.add_argument("--source", type=_binding, action="append", required=True)
    parser.add_argument("--packets", type=_binding, action="append", required=True)
    parser.add_argument("--ownership", type=_binding, action="append", required=True)
    parser.add_argument("--exact-pcs", type=_binding, action="append", required=True)
    parser.add_argument("--p3-ir", type=Path, action="append", default=[])
    parser.add_argument(
        "--link-base", type=_link_base, action="append", default=[], metavar="LIB=ADDR",
        help="the link base the A5-A8 campaigns relocated this library with",
    )
    parser.add_argument("--range-optimizer", dest="range_optimizer", choices=("v1", "v2"))
    parser.add_argument(
        "--product-profile", type=Path,
        help="take guest bases from this product profile (default: the SR contract images)",
    )
    parser.add_argument("--peephole", dest='range_optimizer', choices=('v1', 'v2'), help=argparse.SUPPRESS)
    parser.add_argument(
        "--workers", type=int,
        help="exact-PC publication workers (default: up to 4 host CPUs)",
    )
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    args = parser.parse_args()
    campaigns = _bindings(parser, args.campaign, "campaign")
    sources = _bindings(parser, args.source, "source")
    packets = _bindings(parser, args.packets, "packets")
    ownership = _bindings(parser, args.ownership, "ownership")
    exact_pcs = _bindings(parser, args.exact_pcs, "exact-PC")
    names = set(sources)
    if not names or set(packets) != names or set(ownership) != names:
        parser.error("source, packets, and ownership must bind the same non-empty library set")
    if args.product_profile is not None:
        bases = {
            item["name"]: int(item["guest_base"])
            for item in read_json(args.product_profile).get("images", [])
        }
    else:
        bases = {
            item["name"]: int(item["base"])
            for item in get_sr_contract()["window"]["guest_images"]
        }
    if "sr_guest_support" in bases:
        bases["libsr_guest_support.so"] = bases["sr_guest_support"]
    if not names <= set(bases):
        parser.error("a requested library has no guest base in the contract or product profile")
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
    reporter = ProgressReporter(
        script_name="sr-f-tier-publish", server=args.progress_server,
    ) if args.remote_progress else None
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
        link_address_bias=dict(args.link_base),
    )
    exact = report["exact_pc"]
    print(
        f"sr-a9={report['decision']} instances={report['instances']} "
        f"exact_pc={exact['published_pcs']}/{exact['published_pcs']} "
        f"f_tier={report['f_tier_exact_pcs']} "
        f"traps={report['trap_gate']['exact_pcs']}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
