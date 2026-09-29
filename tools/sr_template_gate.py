#!/usr/bin/env python3
"""Run the compact SR-A1 trap-template gate over census form artifacts."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.sr_template_lint import run_trap_template_gate


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("forms", nargs="+", type=Path)
    parser.add_argument("--assembler", default="aarch64-linux-gnu-as")
    args = parser.parse_args()
    report = run_trap_template_gate(args.forms, assembler=args.assembler)
    print(
        f"sr-a1 decision={report['decision']} forms={report['form_records']} "
        f"censuses={report['censuses']} lint_failures={report['lint_failures']} "
        f"assembly_failures={report['assembly_failures']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
