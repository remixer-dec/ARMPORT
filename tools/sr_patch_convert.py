#!/usr/bin/env python3
"""Convert declared ARM32 instruction patches into an immutable SR-M2 plan."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import read_json
from armport.sr_patch import plan_instruction_patches, write_patch_plan
from armport.sr_patch_data import LiteralImage
from armport.sr_patch_declare import load_patch_declarations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("use a new output artifact path")
    config = read_json(args.config)
    base = args.config.resolve().parent
    image = config.get("literal_image")
    if ("patches" in config) == ("declarations" in config):
        parser.error("provide exactly one of patches or declarations")
    declarations = config.get("patches")
    if "declarations" in config:
        declarations = load_patch_declarations((base / config["declarations"]).resolve(),
                                               source=(base / config["source"]).resolve(),
                                               library=config["library"], guest_base=config["guest_base"])
    report = plan_instruction_patches(
        library=config["library"], build_id=config["build_id"], guest_base=config["guest_base"],
        **{field: (base / config[field]).resolve() for field in ("source", "linked", "emitted", "symbolizer", "a9", "census")},
        patches=declarations, island_symbols=config.get("island_symbols", []),
        packets=(base / config["packets"]).resolve() if config.get("packets") else None,
        literal_image=LiteralImage(**{field: (base / image[field]).resolve()
                                      for field in ("srimg", "ownership", "link_kit")}) if image else None,
    )
    write_patch_plan(report, args.output)
    print(f"sr-m2={report['decision']} patches={report['patches']} "
          f"owners={report['owner_copies']} edits={len(report['edits'])} promotion=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
