#!/usr/bin/env python3
"""Record a GL import-category delta and complete legacy ledger comparison.

Static evidence only: no cache reads, execution or promotion. Artifact contents
retain their canonical identities; terminal diagnostics deliberately omit them.
"""
import argparse
import json
from pathlib import Path
from unittest.mock import patch

from armport.io import write_json
from armport.sr_data_abi import DATA_SIZES
from armport.sr_boundary import (BoundaryImage, PROTOTYPES, build_boundary_ledger,
                                 survey_boundary_imports)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--previous", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--symbol", action="append", default=[],
                        help="All catalog declarations added by this category")
    parser.add_argument("--legacy-exclude", action="append", default=[],
                        help="Earlier catalog additions absent from the retained legacy source baseline")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    added = set(args.symbol)
    if not added <= (PROTOTYPES.keys() | DATA_SIZES.keys()):
        parser.error("category contains a declaration absent from the catalog")
    before = json.loads((args.previous / "boundary-survey.json").read_text())
    project = args.previous.parents[1]
    source = project / "inputs/armeabi-v7a/libUnrealEngine3.so"
    survey = survey_boundary_imports([BoundaryImage("libUnrealEngine3.so", source)])
    missing = {r["symbol"] for r in survey["records"] if r["category"] == "UNDECLARED"}
    old_missing = {r["symbol"] for r in before["records"] if r["category"] == "UNDECLARED"}
    promoted = old_missing & added
    if old_missing - missing != promoted or missing - old_missing:
        raise RuntimeError("unexpected category delta")
    if survey["total_imports"] != before["total_imports"]:
        raise RuntimeError("import population changed")
    write_json(args.output / "boundary-survey.json", survey)
    categories = json.loads((args.previous / "remaining-categories.json").read_text())
    remaining = []
    for row in categories["categories"]:
        symbols = sorted(set(row["symbols"]) & missing)
        if symbols:
            remaining.append(dict(category=row["category"], symbols=symbols, count=len(symbols)))
    if sum(r["count"] for r in remaining) != len(missing) or {s for r in remaining for s in r["symbols"]} != missing:
        raise RuntimeError("remaining-category partition differs")
    write_json(args.output / "remaining-categories.json", dict(total=len(missing), categories=remaining))
    config = Path("armport-workspace/configs/sr-c5-module-v6.json")
    settings = json.loads(config.read_text())
    images = [BoundaryImage(name, (config.parent / settings[key]).resolve()) for name, key in (
        ("libMBExpMobile.so", "mb_source"), ("libfmodex.so", "fmod_source"),
        ("sr_guest_support", "support_source"))]
    current = build_boundary_ledger(images)
    excluded = added | set(args.legacy_exclude)
    if not excluded <= (PROTOTYPES.keys() | DATA_SIZES.keys()):
        parser.error("legacy comparison excludes a declaration absent from the catalog")
    catalog_before = {s: p for s, p in PROTOTYPES.items() if s not in excluded}
    with patch.dict(PROTOTYPES, catalog_before, clear=True), patch(
            "armport.sr_boundary._DATA_SYMBOLS", frozenset(DATA_SIZES.keys() - excluded)):
        baseline = build_boundary_ledger(images)
    if baseline != current:
        raise RuntimeError("complete legacy ledger changed")
    write_json(args.output / "warband-boundary-ledger.json", current)
    report = dict(decision="PASS", accounted_imports=survey["accounted_imports"],
        unresolved_before=len(old_missing), unresolved_after=len(missing),
        new_dmtest_contracts=sorted(promoted), catalog_additions=sorted(added),
        warband_ledger="IDENTICAL_TO_PRECHANGE_SOURCE", cache_reads=0, cache_hits=0,
        exact_pc_promotion="UNMEASURED", campaign="NOT_RUN", apk="NOT_RUN")
    write_json(args.output / "static-check.json", report)
    print(f"static=PASS imports={survey['total_imports']} missing={len(old_missing)}->{len(missing)} "
          "warband=IDENTICAL cache_reads=0 cache_hits=0 exact_pc=UNMEASURED")


if __name__ == "__main__":
    main()
