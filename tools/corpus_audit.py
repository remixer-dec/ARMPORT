#!/usr/bin/env python3
"""Validate and hash the labeled paired compatibility corpus."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.corpus import audit_corpus_manifest  # noqa: E402
from armport.io import write_json  # noqa: E402


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit paired ELF identities, hashes, labels, and rights policy."
    )
    parser.add_argument("manifest", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(arguments)
    try:
        report = audit_corpus_manifest(args.manifest)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.output:
        write_json(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
