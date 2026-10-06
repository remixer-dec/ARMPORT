#!/usr/bin/env python3
"""Construct a linked SR mod, rebuild C2/C5, or publish post-link C7 maps."""

import argparse
from pathlib import Path

from armport.io import read_json
from armport.sr_module import load_product_module_inputs
from armport.sr_patch_build import apply_linked_mod, build_rebuilt_mod, publish_rebuilt_maps
from armport.sr_patch_data import LiteralImage


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("apply", "rebuild", "maps"))
    parser.add_argument("config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    config = read_json(args.config)
    base = args.config.resolve().parent

    def path(value):
        return (base / value).resolve()

    def paths(field):
        return {name: path(value) for name, value in config[field].items()}

    if args.stage == "apply":
        patches = config["patches"]
        report = apply_linked_mod(
            link_kit=path(config["link_kit"]), symbolizer=path(config["symbolizer"]),
            linked=paths("linked"), plans={name: path(row["plan"]) for name, row in patches.items()},
            sources={name: path(row["source"]) for name, row in patches.items()},
            censuses={name: path(row["census"]) for name, row in patches.items()},
            images={name: LiteralImage(path(row["srimg"]), path(row["ownership"]), path(config["link_kit"]))
                    for name, row in patches.items()}, output=args.output,
            function_table_reservations=config.get("function_table_reservations"),
        )
    elif args.stage == "rebuild":
        report = build_rebuilt_mod(inputs=load_product_module_inputs(path(config["module_config"])),
                                   reemissions=paths("reemissions"), output=args.output)
    else:
        report = publish_rebuilt_maps(mod=path(config["mod"]), emitted=paths("emitted"),
                                      linked=paths("linked"), output=args.output)
    print(f"sr-m2-mod={report['decision']} promotion=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
