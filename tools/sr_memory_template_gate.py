#!/usr/bin/env python3
"""Run the compact SR-A6 memory/system construction gate."""

from __future__ import annotations

import argparse
import os
from collections import Counter
from dataclasses import replace
from pathlib import Path

from armport.io import read_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import assemble_template_batch, lint_template_text
from armport.sr_templates_mem import MEMORY_MNEMONICS, emit_memory


DEFAULT_PROGRESS_SERVER = "http://192.168.172.208:8765"


_CONTROL_LOADS = frozenset({
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrd",
    "ldm", "ldmda", "ldmdb", "ldmib", "pop",
})


def _routes_a8(form: dict[str, object]) -> bool:
    mnemonic = str(form.get("base_mnemonic", "")).lower()
    if mnemonic not in _CONTROL_LOADS:
        return False
    roles = form.get("pc_sp_roles")
    if not isinstance(roles, list):
        return False
    paths = {
        str(item.get("path", ""))
        for item in roles
        if isinstance(item, dict) and item.get("role") == "pc"
    }
    if mnemonic in {"ldr", "ldrb", "ldrh", "ldrsb", "ldrsh"}:
        return "operand[0]" in paths
    if mnemonic == "ldrd":
        return bool(paths & {"operand[0]", "operand[1]"})
    if mnemonic == "pop":
        return any(path.startswith("operand[") and "." not in path for path in paths)
    return any(
        path.startswith("operand[") and path != "operand[0]" and "." not in path
        for path in paths
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("census", type=Path, nargs="+")
    parser.add_argument("--assembler", default="aarch64-linux-gnu-as")
    parser.add_argument("--assembly-chunk", type=int, default=250)
    parser.add_argument("--through", choices=("admission", "assembly"), default="assembly")
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
        help="best-effort remote progress base URL",
    )
    args = parser.parse_args()
    if args.assembly_chunk <= 0:
        parser.error("--assembly-chunk must be positive")

    counts: Counter[str] = Counter()
    failures: Counter[str] = Counter()
    pending = []
    base_context = TemplateContext.create(0)
    ordinal = 0
    reporter = ProgressReporter(
        script_name="sr-memory-template-gate", server=args.progress_server
    )
    reporter.report({
        "stage": "sr-a6-local-construction", "phase": "admission-and-assembly",
        "progress": 0.0, "items_completed": 0, "items_total": None,
        "cpus_active": 1, "cpus_total": 1,
    })
    for path in args.census:
        for record in read_jsonl(path.resolve()):
            form = record.get("form_key")
            if not isinstance(form, dict):
                continue
            mnemonic = str(form.get("base_mnemonic", "")).lower()
            if mnemonic not in MEMORY_MNEMONICS:
                continue
            ordinal += 1
            if ordinal % 1000 == 0:
                reporter.report({
                    "stage": "sr-a6-local-construction",
                    "phase": "admission-and-assembly",
                    "progress": None,
                    "items_completed": ordinal,
                    "items_total": None,
                    "cpus_active": 1,
                    "cpus_total": 1,
                })
            ownership = record.get("ownership_pc_counts", {})
            fallback = int(ownership.get("fallback_lookup_qualified", 0)) if isinstance(ownership, dict) else 0
            pc_count = int(record.get("pc_count", 0))
            accepted = pc_count - fallback
            counts["instances"] += 1
            counts["accepted_pcs"] += accepted
            counts["fallback_pcs"] += fallback
            if _routes_a8(form):
                counts["a8_instances"] += 1
                counts["a8_accepted_pcs"] += accepted
                continue
            if accepted == 0:
                counts["held_out_fallback_instances"] += 1
                continue
            counts["denominator"] += accepted
            counts["accepted_instances"] += 1
            instance = TemplateInstance.from_census_record(record)
            exemplars = record.get("exemplar_pcs")
            if not isinstance(exemplars, list) or not exemplars:
                failures["missing_exemplar"] += accepted
                continue
            context = replace(base_context, instance_id=ordinal, guest_pc=int(exemplars[0]))
            emitted = emit_memory(instance, context)
            if emitted.trap_code is not None:
                failures["accepted_trap" if accepted else "fallback_trap"] += accepted or fallback
                continue
            issues = lint_template_text(emitted)
            if issues:
                failures[issues[0].reason_code] += accepted or fallback or 1
                continue
            counts["emitted_pcs"] += accepted
            counts["emitted_instances"] += 1
            if args.through == "assembly":
                pending.append(emitted)
                if len(pending) >= args.assembly_chunk:
                    assemble_template_batch(tuple(pending), assembler=args.assembler)
                    counts["assembled_instances"] += len(pending)
                    pending.clear()
    if pending:
        assemble_template_batch(tuple(pending), assembler=args.assembler)
        counts["assembled_instances"] += len(pending)

    accepted_failures = sum(value for reason, value in failures.items() if reason != "fallback_trap")
    ready = accepted_failures == 0 and counts["emitted_pcs"] == counts["denominator"]
    decision = "READY_FOR_DEVICE_QUALIFICATION" if ready else "STOP"
    reporter.report({
        "stage": "sr-a6-local-construction",
        "phase": "complete" if ready else "stopped",
        "progress": 100.0 if ready else None,
        "items_completed": counts["emitted_instances"],
        "items_total": counts["accepted_instances"],
        "exact_pc_numerator": counts["emitted_pcs"],
        "exact_pc_denominator": counts["denominator"],
        "cpus_active": 1,
        "cpus_total": 1,
    })
    print(
        f"sr-a6-construction={decision} "
        f"exact_pc={counts['emitted_pcs']}/{counts['denominator']} "
        f"instances={counts['emitted_instances']}/{counts['accepted_instances']} "
        f"a8_exact_pc={counts['a8_accepted_pcs']} "
        f"fallback_traps={failures['fallback_trap']} "
        f"assembled={counts['assembled_instances']}"
    )
    if failures:
        print("reasons=" + ",".join(f"{key}:{failures[key]}" for key in sorted(failures)))
    return 0 if ready else 2


if __name__ == "__main__":
    raise SystemExit(main())
