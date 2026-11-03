#!/usr/bin/env python3
"""Write the census bindings the remote worker admits, derived from accepted census summaries."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.sr_qualify import census_binding_from_summary
from armport.sr_qualify_int import (
    C4_FIXTURE_INTEGER_BINDING,
    FMODEX_INTEGER_BINDING,
    MBEXP_INTEGER_BINDING,
    SUPPORT_INTEGER_BINDING,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--census", type=Path, action="append", default=[],
        help="accepted census instances file; its census-summary.json defines the binding",
    )
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    base = [FMODEX_INTEGER_BINDING, MBEXP_INTEGER_BINDING, SUPPORT_INTEGER_BINDING, C4_FIXTURE_INTEGER_BINDING]
    admitted = {binding.library for binding in base}
    extra = []
    for census in args.census:
        binding = census_binding_from_summary(census)
        if binding.library in admitted:
            parser.error(f"census library is already admitted: {binding.library}")
        admitted.add(binding.library)
        extra.append(binding)
    body = {
        "schema_version": 1,
        "bindings": [binding.to_record() for binding in base + extra],
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(body, sort_keys=True, separators=(",", ":")), encoding="ascii",
    )
    print(f"census-bindings={args.output} admitted={len(body['bindings'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
