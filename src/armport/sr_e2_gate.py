"""SR-E2 offline synthetic gate using the actual AArch64 template executor."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest, write_json
from .sr_replay import ReplaySession, compare_traces
from .sr_replay_trace import write_trace
from .sr_target_exec import (NativeTargetExecutor, assemble_template, build_native_executor,
                             deterministic_selftest_state)
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_templates_int import emit_integer
from .sr_trace import PLAN_SCHEMA, PLAN_SCHEMA_VERSION, TraceError


def run_synthetic_gate(output: Path) -> dict[str, Any]:
    if output.exists():
        raise TraceError("SR_E2_GATE_OUTPUT: fresh output namespace required")
    output.mkdir(parents=True)
    pc = 0x11000000
    imports = [
        {"index": 0, "symbol": "getpid", "parameters": [], "return_class": "int32", "buffers": [], "trace_policy": "always"},
        {"index": 1, "symbol": "diagnostic_observe", "parameters": [{"class": "int32", "word": 0, "width": 1}],
         "return_class": "int32", "buffers": [], "trace_policy": "always"},
    ]
    plan = {"schema": PLAN_SCHEMA, "schema_version": PLAN_SCHEMA_VERSION,
            "boundary_ledger_id": "00" * 32, "imports": imports}
    plan["trace_plan_id"] = stable_digest(plan)
    write_json(output / "trace-plan.json", plan)
    instance = TemplateInstance("A32", bytes.fromhex("020081e0"), None,
                                {"isa": "A32", "base_mnemonic": "add"}, "synthetic.so")
    template = emit_integer(instance, TemplateContext.create(1, guest_pc=pc))
    if template.trap_code:
        raise TraceError("SR_E2_GATE_CONSTRUCTION: synthetic add template unsupported")
    # Inject ONE emitted instruction fault, not a forged/edited trace result.
    sites = [i for i, line in enumerate(template.lines) if line.startswith("add ")]
    if len(sites) != 1:
        raise TraceError("SR_E2_GATE_CONSTRUCTION: expected one synthetic arithmetic site")
    lines = list(template.lines)
    lines[sites[0]] = lines[sites[0]].replace("add ", "sub ", 1)
    fault = replace(template, lines=tuple(lines))
    vectors = [(7, 3), (0xffffffff, 1), (0, 2), (0x80000000, 0x7fffffff), (91, 13), (1, 0xffffffff)]
    states = []
    for index, (a, b) in enumerate(vectors):
        base = deterministic_selftest_state(index)
        core = list(base.core)
        core[1:3] = a, b
        states.append(replace(base, core=tuple(core)))
    executor = NativeTargetExecutor(build_native_executor(output / "executor.so"))
    correct = executor.execute(assemble_template(template), states, guest_pc=pc, guest_instruction_size=4)
    broken = executor.execute(assemble_template(fault), states, guest_pc=pc, guest_instruction_size=4)
    expected = [(a + b) & 0xffffffff for a, b in vectors]
    if any(o.trap_code or o.core[0] != value for o, value in zip(correct, expected, strict=True)):
        raise TraceError("SR_E2_GATE_SOURCE_BEHAVIOR: native template differs from independent addition")

    def records(values: list[int], pid: int = 123) -> list[dict[str, Any]]:
        result = []
        for index, value in enumerate(values):
            for name, arguments, returned in (("getpid", [], pid), ("diagnostic_observe", [{"class": "int32", "words": [value]}], 0)):
                result.append({"kind": "call", "name": name, "thread": 1, "sequence": len(result),
                               "arguments": arguments, "buffers": [], "result": [returned, 0], "return_class": "int32",
                               "errno": 0, "timestamp_ns": 0, "flags": 0})
        return result

    reference = records(expected)
    live = records([o.core[0] for o in correct])
    faulty = records([o.core[0] for o in broken])
    for name, rows in (("reference", reference), ("correct", live), ("fault", faulty)):
        write_trace(output / f"{name}.trace", plan, rows)
    write_json(output / "fault-context.json", {"schema": "armport_sr_e2_context_v1",
               "trace_sha256": sha256_file(output / "fault.trace"),
               "records": [{"thread": 1, "sequence": i, "guest_pc": pc, "guest_backtrace": [pc, pc + 0x100]}
                           for i in range(1, len(faulty), 2)]})
    baseline = compare_traces(output / "trace-plan.json", output / "reference.trace", output / "correct.trace")
    injected = compare_traces(output / "trace-plan.json", output / "reference.trace", output / "fault.trace",
                              context_path=output / "fault-context.json")
    if baseline["decision"] != "PASS" or injected["decision"] != "FAIL" or injected["first_divergence"]["guest_pc"] != pc:
        raise TraceError("SR_E2_GATE_DETECTION: baseline or injected fault detection failed")
    session = ReplaySession(output / "trace-plan.json", output / "reference.trace", ["getpid"])
    replayed = records([o.core[0] for o in correct], pid=999)
    for actual in replayed:
        replacement = session.enter(actual)
        if replacement is None:
            session.leave(actual)
        else:
            actual.update(replacement)
    session.finish()
    write_trace(output / "replay.trace", plan, replayed)
    replay = compare_traces(output / "trace-plan.json", output / "reference.trace", output / "replay.trace")
    if replay["decision"] != "PASS":
        raise TraceError("SR_E2_GATE_REPLAY: scalar replay did not eliminate divergence")
    for name, report in (("baseline", baseline), ("injected", injected), ("replay", replay)):
        write_json(output / f"{name}-compare.json", report)
    report = {"schema": "armport_sr_e2_synthetic_gate_v1", "decision": "PASS", "vectors": len(vectors),
              "injected_instruction_sites": 1, "detected_instruction_sites": 1,
              "baseline_records": baseline["matched_records"], "replay_records": replay["matched_records"],
              "fault_reason": injected["first_divergence"]["reason"],
              "m1_replay": "PENDING_DEVICE", "exact_pc_promotion": "NOT_A_PROMOTION_CAMPAIGN"}
    write_json(output / "gate.json", report)
    return report
