"""Prepare immutable scalar contracts and data-independent Android E2 gates.

No game assumptions, no device deployment, and no content-address migration.
The native backend admits only all-calls scalar plans, never an M1 subset.
"""
from __future__ import annotations

import json
import io
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any, Sequence

from .io import read_json, sha256_file, stable_digest, write_json
from .sr_replay import compare_traces, scalar_replay_reason
from .sr_replay_trace import read_trace, trace_imports, write_trace
from .sr_template_core import TemplateContext, TemplateInstance
from .sr_templates_int import emit_integer
from .sr_trace import PLAN_SCHEMA, TraceError, load_trace_plan
from .sr_trace_overlay import TRACE_MACRO

ROOT = Path(__file__).resolve().parents[2]
SCALARS = frozenset({"int32", "uint32", "f32_softfp", "int64_pair", "int64", "uint64", "f64_softfp"})
VECTORS = ((7, 3), (0xffffffff, 1), (0, 2), (0x80000000, 0x7fffffff), (91, 13), (1, 0xffffffff))
CASES = (("record", "correct", "record"), ("replay", "correct", "replay"),
         ("fault-record", "fault", "record"), ("fault", "fault", "replay"),
         ("live-fault", "correct", "live-fault"), ("missing", "correct", "missing"))


def prepare_scalar_contract(plan_path: Path, reference: Path, symbols: Sequence[str]) -> tuple[str, dict[str, Any]]:
    """Validate the WHOLE contract before emitting any native table bytes."""
    plan = load_trace_plan(plan_path)
    imports = trace_imports(plan)
    selected = set(symbols)
    if len(selected) != len(symbols) or not selected <= imports.keys():
        raise TraceError("SR_E2_NATIVE_SELECTION: duplicate/unknown replay import")
    for name, meta in imports.items():
        if not name or not name.isascii() or any(ord(c)<32 for c in name):
            raise TraceError("SR_E2_NATIVE_CONTRACT: invalid symbol string")
        if (meta.get("trace_policy") != "always" or meta.get("buffers") or
                meta["return_class"] not in SCALARS | {"void"} or
                any(p["class"] not in SCALARS for p in meta["parameters"])):
            raise TraceError(f"SR_E2_NATIVE_CONTRACT: {name}: requires policy/pointer/buffer adapter")
        if name in selected and scalar_replay_reason(meta):
            raise TraceError(f"SR_E2_NATIVE_REPLAY: {name}: {scalar_replay_reason(meta)}")
        for parameter in meta["parameters"]:
            wide = parameter["class"] in {"int64_pair", "int64", "uint64", "f64_softfp"}
            if parameter["width"] != (2 if wide else 1) or (wide and parameter["word"] % 2):
                raise TraceError(f"SR_E2_NATIVE_CONTRACT: {name}: invalid scalar ABI layout")
    records = sorted(read_trace(reference, plan), key=lambda r: (r["thread"], r["sequence"]))
    if any(r["kind"] != "call" or r["buffers"] for r in records):
        raise TraceError("SR_E2_NATIVE_CONTRACT: structural events/buffers need adapters")
    if not selected <= {r["name"] for r in records}:
        raise TraceError("SR_E2_NATIVE_SELECTION: unobserved replay import")
    lines = ['#include "sr_e2_scalar_backend.h"',
             f"#define E2_IMPORT_COUNT {len(imports)}", f"#define E2_RECORD_COUNT {len(records)}",
             "static const uint8_t e2_ledger_id[32] = {" +
             ",".join(str(b) for b in bytes.fromhex(plan["boundary_ledger_id"])) + "};",
             "static const struct sr_e2_scalar_import e2_imports[] = {"]
    for name, meta in imports.items():
        mask = sum(1 << (p["word"] + i) for p in meta["parameters"] for i in range(p["width"]))
        words = max((p["word"] + p["width"] for p in meta["parameters"]), default=0)
        returned = meta["return_class"]
        width = 0 if returned == "void" else 2 if returned in {"int64_pair", "int64", "uint64", "f64_softfp"} else 1
        lines.append(f"  {{{{{meta['index']},{json.dumps(name)},{words},{width},"
                     f"{int(scalar_replay_reason(meta) is None)}}},{mask},{int(name in selected)}}},")
    lines += ["};", "static const struct sr_e2_scalar_record e2_reference[] = {"]
    for r in records:
        meta = imports[r["name"]]
        words = [0] * 24
        for p, a in zip(meta["parameters"], r["arguments"], strict=True):
            words[p["word"]:p["word"] + p["width"]] = a["words"]
        lines.append(f"  {{{r['thread']},{meta['index']},{r['sequence']}ULL,"
                     "{" + ",".join(f"{w}u" for w in words) + "}," +
                     "{" + ",".join(f"{w}u" for w in r["result"]) + f"}},{r['errno']}}},")
    lines += ["};", ""]
    contract = {"schema": "armport_sr_e2_native_scalar_contract_v1", "trace_plan_id": plan["trace_plan_id"],
                "reference_sha256": sha256_file(reference), "replay_imports": sorted(selected),
                "imports": len(imports), "records": len(records), "threads": len({r["thread"] for r in records})}
    # One native table boundary binds its schema/layout and validated inputs.
    contract["native_contract_id"] = stable_digest(contract)
    return "\n".join(lines), contract


def _fixture_plan() -> dict[str, Any]:
    layouts = [("getpid", [], "int32"), ("diagnostic_observe", [("int32", 0, 1)], "int32"),
               ("diagnostic_wide", [("int32", 0, 1), ("int64_pair", 2, 2), ("int32", 4, 1), ("int32", 5, 1)], "int64_pair"),
               ("diagnostic_void", [], "void")]
    imports = [{"index": i, "symbol": name, "parameters": [{"class": c, "word": w, "width": n} for c, w, n in params],
                "return_class": returned, "buffers": [], "trace_policy": "always"}
               for i, (name, params, returned) in enumerate(layouts)]
    plan = {"schema": PLAN_SCHEMA, "schema_version": 1, "boundary_ledger_id": "00" * 32, "imports": imports}
    plan["trace_plan_id"] = stable_digest(plan)
    return plan


def prepare_native_fixture(output: Path) -> dict[str, Any]:
    if output.exists():
        raise TraceError("SR_E2_NATIVE_OUTPUT: fresh output required")
    plan = _fixture_plan()
    rows = []
    def append(index: int, sequence: int, result: list[int], err: int, values: list[list[int]], thread: int = 17) -> None:
        meta = plan["imports"][index]
        rows.append({"kind": "call", "name": meta["symbol"], "thread": thread, "sequence": sequence,
                     "arguments": [{"class": p["class"], "words": w} for p, w in zip(meta["parameters"], values, strict=True)],
                     "result": result, "return_class": meta["return_class"], "errno": err,
                     "buffers": [], "flags": 0, "timestamp_ns": 0})
    append(0, 0, [123, 0], 7, [])
    append(1, 1, [42, 0], 0, [[41]])
    append(2, 2, [0x12345684, 0x9abcdef0], 9, [[1], [0x12345678, 0x9abcdef0], [5], [6]])
    append(3, 3, [0, 0], 0, [])
    append(1, 4, [100, 0], 0, [[99]])
    append(0, 5, [123, 0], 7, [])
    for seq, (a, b) in enumerate(VECTORS, 6):
        value = (a + b) & 0xffffffff
        append(1, seq, [(value + 1) & 0xffffffff, 0], 0, [[value]])
    append(0, 0, [123, 0], 7, [], 23)
    append(1, 1, [12, 0], 0, [[11]], 23)
    output.mkdir(parents=True)
    write_json(output / "trace-plan.json", plan)
    write_trace(output / "reference.trace", plan, rows)
    header, contract = prepare_scalar_contract(output / "trace-plan.json", output / "reference.trace", ["getpid"])
    (output / "e2_fixture_contract.h").write_text(header)
    write_json(output / "native-contract.json", contract)
    fixture = TemplateInstance("A32", bytes.fromhex("020081e0"), None, {"isa": "A32", "base_mnemonic": "add"}, "synthetic.so")
    template = emit_integer(fixture, TemplateContext.create(1, guest_pc=0x11000000))
    sites = [i for i, line in enumerate(template.lines) if line.startswith("add ")]
    if template.trap_code or len(sites) != 1:
        raise TraceError("SR_E2_NATIVE_CONSTRUCTION: expected one arithmetic site")
    for kind in ("correct", "fault"):
        lines = list(template.lines)
        if kind == "fault":
            lines[sites[0]] = lines[sites[0]].replace("add ", "sub ", 1)
        assembly = ".arch armv8-a\n.text\n.global sr_e2_arithmetic\n.type sr_e2_arithmetic,%function\nsr_e2_arithmetic:\n"
        # Move two HOST ABI arguments into the template's guest r1/r2 locations.
        assembly += "mov w2,w1\nmov w1,w0\n" + "\n".join(lines) + '\nret\n.section .note.GNU-stack,"",%progbits\n'
        (output / f"arithmetic-{kind}.S").write_text(assembly)
    (output / "thunk.S").write_text('#include "sr_runtime.h"\n.arch armv8-a\n.text\n' + TRACE_MACRO +
        '\nSR_E2_THUNK sr_e2_fixture_thunk, sr_e2_fixture_observe\n.section .note.GNU-stack,"",%progbits\n')
    for source in ("sr_e2_trace.h", "sr_e2_trace.c", "sr_e2_scalar_backend.h", "sr_e2_scalar_backend.c"):
        shutil.copyfile(ROOT / "native/sr_trace" / source, output / source)
    for source in ("e2_device_tests.c", "e2_linux_enter.S"):
        shutil.copyfile(ROOT / "native/sr_trace/tests" / source, output / source)
    shutil.copyfile(ROOT / "native/sr_runtime/sr_runtime.h", output / "sr_runtime.h")
    return {"decision": "PREPARED", "records": len(rows), "threads": 2, "vectors": len(VECTORS)}


def compile_native_fixture(kit: Path, compiler: str = "gcc", linker: str | None = None) -> None:
    header, contract = prepare_scalar_contract(kit / "trace-plan.json", kit / "reference.trace", ["getpid"])
    if (read_json(kit / "native-contract.json") != contract or
            (kit / "e2_fixture_contract.h").read_text() != header):
        raise TraceError("SR_E2_NATIVE_BINDING: prepared table differs from validated reference")
    for kind in ("correct", "fault"):
        target = kit / f"native-e2-{kind}"
        if target.exists():
            raise TraceError("SR_E2_NATIVE_OUTPUT: executable exists")
        command = [compiler, "-std=c11", "-D_POSIX_C_SOURCE=200809L", "-O2", "-Wall", "-Wextra", "-Werror",
                   "-fno-builtin", "-fPIE", "-pie", "-pthread", "-I", str(kit)]
        if linker:
            command.append(f"-fuse-ld={linker}")
        command += [str(kit / name) for name in ("sr_e2_trace.c", "sr_e2_scalar_backend.c", "e2_device_tests.c",
                                                "e2_linux_enter.S", "thunk.S", f"arithmetic-{kind}.S")]
        completed = subprocess.run(command + ["-o", str(target)], capture_output=True, text=True)
        if completed.returncode:
            raise TraceError("SR_E2_NATIVE_COMPILE: " + completed.stderr[:1500])


def analyze_native_fixture(kit: Path, capture: Path) -> dict[str, Any]:
    _, contract = prepare_scalar_contract(kit / "trace-plan.json", kit / "reference.trace", ["getpid"])
    if read_json(kit / "native-contract.json") != contract:
        raise TraceError("SR_E2_NATIVE_BINDING: reference contract changed")
    plan = kit / "trace-plan.json"
    reference = kit / "reference.trace"
    reports = {}
    for name in ("record", "replay"):
        status = read_json(capture / f"{name}-status.json")
        if status.get("returncode") != 0 or "decision=PASS" not in status.get("stdout", ""):
            raise TraceError(f"SR_E2_NATIVE_GATE: {name} process failed")
        reports[name] = compare_traces(plan, reference, capture / f"{name}.trace")
        if reports[name]["decision"] != "PASS":
            raise TraceError(f"SR_E2_NATIVE_GATE: {name} mismatch")
        write_json(capture / f"{name}-compare.json", reports[name])
    status = read_json(capture / "fault-record-status.json")
    if status.get("returncode") != 0 or "decision=PASS" not in status.get("stdout", ""):
        raise TraceError("SR_E2_NATIVE_GATE: injected recorder failed")
    fault_trace = capture / "fault-record.trace"
    write_json(capture / "fault-context.json", {
        "schema": "armport_sr_e2_context_v1", "trace_sha256": sha256_file(fault_trace),
        "records": [{"thread": 17, "sequence": i, "guest_pc": 0x11000000, "guest_backtrace": []}
                    for i in range(6, 6 + len(VECTORS))]})
    injected = compare_traces(plan, reference, fault_trace, context_path=capture / "fault-context.json")
    if (injected["decision"] != "FAIL" or injected["first_divergence"]["reason"] != "arguments" or
            injected["first_divergence"]["guest_pc"] != 0x11000000):
        raise TraceError("SR_E2_NATIVE_GATE: injected instruction not located")
    write_json(capture / "injected-compare.json", injected)
    for name, reason in (("fault", "arguments_or_order"), ("live-fault", "result_or_errno"), ("missing", "missing_call")):
        # Expected negative controls must be rejected, not matched as prefixes.
        status = read_json(capture / f"{name}-status.json")
        if status.get("returncode") != 2 or f"backend={reason}" not in status.get("stdout", ""):
            raise TraceError(f"SR_E2_NATIVE_GATE: {name} negative control was not detected")
        try:
            read_trace(capture / f"{name}.trace", load_trace_plan(plan))
        except TraceError as exc:
            if "SR_E2_CAPTURE" not in str(exc):
                raise
        else:
            raise TraceError(f"SR_E2_NATIVE_GATE: {name} failed prefix was accepted")
    report = {"schema": "armport_sr_e2_native_gate_v1", "decision": "PASS", "records": reports["record"]["matched_records"],
              "replay_records": reports["replay"]["matched_records"], "threads": 2, "vectors": len(VECTORS),
              "negative_controls": 4, "injected_instruction_sites": 1, "detected_instruction_sites": 1,
              "m1_replay": "NOT_RUN", "exact_pc_promotion": "NOT_A_PROMOTION_CAMPAIGN"}
    write_json(capture / "gate.json", report)
    return report


def native_fixture_status(capture: Path) -> dict[str, Any]:
    """Read only: describe the first failed/unrun predeclared process stage."""
    completed = 0
    for name, _, _ in CASES:
        path = capture / f"{name}-status.json"
        if not path.is_file():
            return {"decision": "INCOMPLETE", "stage": name, "completed": completed,
                    "remaining": len(CASES) - completed}
        status = read_json(path)
        expected = 0 if name in {"record", "replay", "fault-record"} else 2
        if status.get("returncode") != expected:
            return {"decision": "STOP", "stage": name, "completed": completed,
                    "returncode": status.get("returncode"), "expected_returncode": expected,
                    "remaining": len(CASES) - completed - 1,
                    "exact_pc_promotion": "NOT_A_PROMOTION_CAMPAIGN", "device_execution": "NOT_RUN"}
        completed += 1
    return {"decision": "PROCESSES_COMPLETE", "completed": completed, "comparison": "SEPARATE_GATE"}


def render_device_runner() -> str:
    """POSIX shell-only transport, generated from the same predeclared cases."""
    lines = ["#!/system/bin/sh", "set -eu", 'cd "$(dirname "$0")"',
             "test ! -e capture", "mkdir capture", "run_case() {",
             '  name=$1; binary=$2; mode=$3; expected=$4',
             '  if "./native-e2-$binary" "$mode" "capture/$name.trace" >"capture/$name.stdout" 2>"capture/$name.stderr"; then',
             "    rc=0", "  else", "    rc=$?", "  fi",
             '  printf "%s\\n" "$rc" >"capture/$name.rc"',
             '  printf "sr-e2-device case=%s returncode=%s expected=%s\\n" "$name" "$rc" "$expected"',
             '  test "$rc" = "$expected"', "}"]
    for name, binary, mode in CASES:
        expected = 0 if name in {"record", "replay", "fault-record"} else 2
        lines.append(f"run_case {name} {binary} {mode} {expected} || exit 2")
    lines += ["echo 'sr-e2-device decision=PROCESSES_COMPLETE cases=6'", ""]
    return "\n".join(lines)


def ingest_device_capture(payload: bytes, capture: Path) -> dict[str, Any]:
    """Reject unsafe/truncated transport; retain raw bytes and failed evidence."""
    if capture.exists():
        raise TraceError("SR_E2_NATIVE_OUTPUT: fresh capture required")
    if len(payload) > 2 * 1024 * 1024:
        raise TraceError("SR_E2_NATIVE_TRANSFER: capture archive too large")
    allowed = {f"capture/{name}.{extension}" for name, _, _ in CASES for extension in ("trace", "stdout", "stderr", "rc")}
    extracted = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            total = 0
            for member in archive:
                if member.isdir() and member.name.rstrip("/") == "capture":
                    continue
                if not member.isfile() or member.name not in allowed or member.name in extracted:
                    raise TraceError("SR_E2_NATIVE_TRANSFER: unsafe/unexpected/duplicate archive member")
                total += member.size
                if member.size < 0 or total > 2 * 1024 * 1024:
                    raise TraceError("SR_E2_NATIVE_TRANSFER: expanded capture too large")
                stream = archive.extractfile(member)
                if stream is None:
                    raise TraceError("SR_E2_NATIVE_TRANSFER: missing archive data")
                extracted[member.name] = stream.read()
                if len(extracted[member.name]) != member.size:
                    raise TraceError("SR_E2_NATIVE_TRANSFER: truncated archive data")
    except (tarfile.TarError, EOFError) as exc:
        raise TraceError("SR_E2_NATIVE_TRANSFER: invalid capture archive") from exc
    capture.mkdir(parents=True)
    (capture / "device-capture.tar.gz").write_bytes(payload)
    for member, data in extracted.items():
        with (capture / Path(member).name).open("xb") as stream:
            stream.write(data)
    for name, _, _ in CASES:
        rc = capture / f"{name}.rc"
        if not rc.exists():
            break
        text = rc.read_text().strip()
        if not text.isdecimal() or not 0 <= int(text) <= 255:
            raise TraceError("SR_E2_NATIVE_TRANSFER: invalid process exit code")
        for extension in ("stdout", "stderr", "trace"):
            if not (capture / f"{name}.{extension}").is_file():
                raise TraceError("SR_E2_NATIVE_TRANSFER: incomplete process artifact")
        write_json(capture / f"{name}-status.json", {"returncode": int(text),
            "stdout": (capture / f"{name}.stdout").read_text(errors="replace"),
            "stderr": (capture / f"{name}.stderr").read_text(errors="replace")})
    report = native_fixture_status(capture)
    if report["decision"] == "STOP":
        report["device_execution"] = "STOPPED"
        write_json(capture / "failure.json", report)
    return report
