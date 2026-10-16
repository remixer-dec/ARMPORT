#!/usr/bin/env python3
"""Prepare a mod source or re-emit it after fresh extraction/census/A9 admission."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import read_json
from armport.sr_function import EmitLibrary
from armport.sr_patch_rebuild import prepare_patch_rebuild, reemit_patch_rebuild
from armport.sr_patch_declare import load_patch_declarations


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stage", choices=("prepare", "reemit"))
    parser.add_argument("config", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    config = read_json(args.config)
    base = args.config.resolve().parent

    def path(field):
        return (base / config[field]).resolve()

    library = EmitLibrary(config["library"], path("source"), path("packets"), path("census"),
                          config["guest_base"], path("ownership"))
    if args.stage == "prepare":
        if ("patches" in config) == ("declarations" in config):
            parser.error("provide exactly one of patches or declarations")
        declarations = config.get("patches")
        if "declarations" in config:
            declarations = load_patch_declarations(path("declarations"), source=library.source,
                                                   library=library.name, guest_base=library.image_base)
        report = prepare_patch_rebuild(library=library, emitted=path("emitted"), build_id=config["build_id"],
                                      patches=declarations, output=args.output)
        print(f"sr-m2-rebuild={report['decision']} patches={len(report['patches'])} "
              f"affected_functions={len(report['affected_owner_functions'])} promotion=0")
    else:
        report = reemit_patch_rebuild(request=path("request"),
                                     library=library, structural=path("structural"),
                                     a9=path("a9"), output=args.output,
                                     assembler=config.get("assembler", "aarch64-linux-gnu-as"),
                                     workers=config.get("workers"), range_optimizer=config.get("peephole"))
        print(f"sr-m2-rebuild={report['decision']} functions={report['functions']} promotion=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
