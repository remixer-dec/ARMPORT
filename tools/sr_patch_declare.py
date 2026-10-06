#!/usr/bin/env python3
"""Capture semantic patch preimages from the actual source ELF."""

import argparse
from pathlib import Path

from armport.io import read_json, write_json
from armport.sr_patch_declare import declare_instruction_patches


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recipe", type=Path)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("use a new declaration artifact")
    recipe = read_json(args.recipe)
    if recipe.get("schema") != "armport_sr_semantic_patch_recipe_v1":
        parser.error("unsupported semantic patch recipe")
    report = declare_instruction_patches(source=args.source, library=recipe["library"],
                                         guest_base=recipe["guest_base"], declarations=recipe["declarations"])
    write_json(args.output, report)
    print(f"sr-m2-declarations={report['decision']} patches={len(report['patches'])} promotion=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
