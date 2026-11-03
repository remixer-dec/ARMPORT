#!/usr/bin/env python3
"""Run SR-B2 object verification and publish S-tier when SR-A9 is present."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_function import EmitLibrary
from armport.sr_verify_struct import STRUCTURAL_CACHE_SPAN, verify_structural_library
from armport.sr_product import load_product_profile, product_image_bases
from armport.sr_static_stage_cache import StaticStageCache, STRUCTURAL_FILES, structural_inputs


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--packets", type=Path, required=True)
    parser.add_argument("--census", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--emit-library", type=Path, required=True)
    parser.add_argument("--f-tier", type=Path)
    parser.add_argument("--product-profile", type=Path,
                        help="explicit image bases; omitted uses the Warband contract")
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    args = parser.parse_args()
    if args.workers < 1:
        parser.error('--workers must be positive')
    if args.product_profile is not None:
        bases = product_image_bases(load_product_profile(args.product_profile))
    else:
        bases = {
            item["name"]: int(item["base"])
            for item in get_sr_contract()["window"]["guest_images"]
        }
    if "sr_guest_support" in bases:
        bases["libsr_guest_support.so"] = bases["sr_guest_support"]
    if args.library not in bases:
        parser.error("library has no contract guest base")
    reporter = ProgressReporter(
        script_name="sr-structural-verify", server=args.progress_server,
    ) if args.remote_progress else None
    if reporter is not None:
        reporter.report(stage='sr-b2-structural', phase='bind persistent cache inputs', progress=0)
    cache = StaticStageCache(stage='sr-b2-structural', parameters=dict(library=args.library),
        inputs=structural_inputs(args), script=Path(__file__), files=STRUCTURAL_FILES,
        summary='sr-b2-summary.json', decision='PASS')
    if reporter is not None:
        # Binding hashed every input (~60% of the cache span); lookup may rehash for legacy keys.
        low, high = STRUCTURAL_CACHE_SPAN
        reporter.report(stage='sr-b2-structural', phase='look up persistent cache',
                        progress=low + 0.6 * (high - low))
    summary = cache.restore(args.output_dir)
    hit = summary is not None
    if summary is None:
        summary = verify_structural_library(
            EmitLibrary(
                args.library, args.source, args.packets, args.census,
                bases[args.library], args.ownership,
            ),
            args.emit_library,
            args.output_dir,
            f_tier=args.f_tier,
            workers=args.workers,
            progress_callback=None if reporter is None else reporter.report,
        )
    publication = None if hit else cache.publish(args.output_dir)
    cache.report(reporter, hit=hit, publication=publication)
    promotion = summary["promotion"]
    print(
        f"sr-b2={summary['decision']} library={summary['library']} "
        f"functions={summary['functions']}/{summary['planned_functions']} "
        f"pcs={summary['mapped_pcs']} violations={summary['structural_violations']} "
        f"f_checked={summary['f_tier']['checked_pc_copies']} "
        f"f_held_out={summary['f_tier']['held_out_fallback_pc_copies']} "
        f"s_functions={promotion['functions']['numerator']}/"
        f"{promotion['functions']['denominator']} "
        f"s_exact_pc={promotion['exact_pcs']['numerator']}/"
        f"{promotion['exact_pcs']['denominator']}"
    )
    return 0 if summary["decision"] in {"PASS", "BLOCKED_ON_SR_A9"} else 2


if __name__ == "__main__":
    sys.exit(main())
