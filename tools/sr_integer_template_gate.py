#!/usr/bin/env python3
"""Run the compact SR-A5 integer construction gate over census instances."""

from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import replace
from pathlib import Path

from armport.io import read_jsonl
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import assemble_template_batch, lint_template_text
from armport.sr_templates_int import INTEGER_MNEMONICS, emit_integer


def _is_pc_destination(record: dict[str, object]) -> bool:
    form = record.get("form_key")
    if not isinstance(form, dict):
        return False
    roles = form.get("pc_sp_roles")
    return isinstance(roles, list) and any(
        isinstance(item, dict)
        and item.get("path") == "operand[0]"
        and item.get("role") == "pc"
        for item in roles
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("census", type=Path, nargs="+")
    parser.add_argument("--assembler", default="aarch64-linux-gnu-as")
    parser.add_argument("--assembly-chunk", type=int, default=250)
    parser.add_argument(
        "--through", choices=("admission", "assembly"), default="assembly"
    )
    args = parser.parse_args()
    if args.assembly_chunk <= 0:
        parser.error("--assembly-chunk must be positive")

    counts: Counter[str] = Counter()
    failures: Counter[str] = Counter()
    results = []
    base_context = TemplateContext.create(0)
    ordinal = 0
    for path in args.census:
        for record in read_jsonl(path.resolve()):
            form = record.get("form_key")
            if not isinstance(form, dict):
                failures["malformed_form"] += 1
                continue
            mnemonic = str(form.get("base_mnemonic", "")).lower()
            if mnemonic not in INTEGER_MNEMONICS:
                continue
            ordinal += 1
            ownership = record.get("ownership_pc_counts", {})
            fallback = (
                int(ownership.get("fallback_lookup_qualified", 0))
                if isinstance(ownership, dict)
                else 0
            )
            pc_count = int(record.get("pc_count", 0))
            accepted = pc_count - fallback
            counts["instances"] += 1
            counts["accepted_pcs"] += accepted
            counts["fallback_pcs"] += fallback
            if _is_pc_destination(record):
                counts["a8_instances"] += 1
                counts["a8_accepted_pcs"] += accepted
                counts["a8_fallback_pcs"] += fallback
                continue
            counts["a5_denominator"] += accepted
            instance = TemplateInstance.from_census_record(record)
            exemplars = record.get("exemplar_pcs")
            if not isinstance(exemplars, list) or not exemplars:
                failures["missing_exemplar"] += accepted
                continue
            context = replace(
                base_context,
                instance_id=ordinal,
                guest_pc=int(exemplars[0]),
            )
            emitted = emit_integer(instance, context)
            if emitted.trap_code is not None:
                category = "accepted_trap" if accepted else "fallback_trap"
                failures[category] += accepted or fallback
                continue
            issues = lint_template_text(emitted)
            if issues:
                failures[issues[0].reason_code] += accepted or fallback or 1
                continue
            counts["a5_emitted_pcs"] += accepted
            counts["emitted_instances"] += 1
            if args.through == "assembly":
                results.append(emitted)
                if len(results) >= args.assembly_chunk:
                    assemble_template_batch(tuple(results), assembler=args.assembler)
                    counts["assembled_instances"] += len(results)
                    results.clear()
    if results:
        assemble_template_batch(tuple(results), assembler=args.assembler)
        counts["assembled_instances"] += len(results)

    accepted_failures = sum(
        value for reason, value in failures.items() if reason != "fallback_trap"
    )
    ready = (
        accepted_failures == 0
        and counts["a5_emitted_pcs"] == counts["a5_denominator"]
    )
    decision = "READY_FOR_DEVICE_QUALIFICATION" if ready else "STOP"
    print(
        f"sr-a5-construction={decision} "
        f"exact_pc={counts['a5_emitted_pcs']}/{counts['a5_denominator']} "
        f"instances={counts['emitted_instances']}/{counts['instances'] - counts['a8_instances']} "
        f"a8_exact_pc={counts['a8_accepted_pcs']} "
        f"fallback_traps={failures['fallback_trap']} "
        f"assembled={counts['assembled_instances']}"
    )
    if failures:
        print(
            "reasons="
            + ",".join(f"{reason}:{failures[reason]}" for reason in sorted(failures))
        )
    return 0 if ready else 2


if __name__ == "__main__":
    raise SystemExit(main())
