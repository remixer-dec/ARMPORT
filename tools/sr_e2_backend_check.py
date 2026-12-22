#!/usr/bin/env python3
"""Ingest and independently decode predeclared native backend component checks.

These fixtures never admit a game cohort, supply game data, or close SR-E2.
"""
from __future__ import annotations

import argparse
import base64
import io
import json
import sys
import tarfile
from pathlib import Path

from armport.io import stable_digest, write_json
from armport.sr_replay_trace import read_trace
from armport.sr_replay_context import materialize_context
from armport.sr_replay_payloads import materialize_payloads
from armport.sr_trace import BufferRule, PLAN_SCHEMA, TraceError, iter_trace

MODES = ("record", "live", "replay", "byte-binding", "unknown-context", "arguments",
         "prepare-mismatch", "complete-mismatch", "unadmitted", "null-source", "invalid-contract")
SUCCESS = MODES[:5]
LIMIT = 2 * 1024 * 1024
API_MODES = ("contracts", "resources", "logical", "math", "file", "query",
             "live-0", "live-1", "live-2", "live-3", "live-blocking", "observe")
VARIADIC_MODES = ("record", "reject", "partial", "live", "live-scalar", "live-padding", "live-digest", "live-missing", "live-corrupt")


def variadic_fixture_plan() -> dict:
    imports = []
    for i, (symbol, first, format_argument) in enumerate((("format_contract", 3, 2), ("scan_contract", 2, 1))):
        imports.append({"index": i, "symbol": symbol, "return_class": "int32", "trace_policy": "always", "sample_limit": 0,
            "parameters": [{"class": "uint32" if word < first else "varargs(aapcs_word)", "word": word, "width": 1}
                           for word in range(24)],
            "variadic": {"mode": "scanf" if i else "printf", "format_argument": format_argument, "first_word": first, "word_limit": 24},
            "buffers": [r.as_record() for r in ([BufferRule(0, "pre", "cstring"), BufferRule(1, "pre", "cstring")] if i else
                        [BufferRule(2, "pre", "cstring"), BufferRule(0, "post", "result_nul_min_arg", a=1)])]})
    p = {"schema": PLAN_SCHEMA, "schema_version": 1, "boundary_ledger_id": "00" * 32, "imports": imports}
    p["trace_plan_id"] = stable_digest(p)
    return p


def check_variadic(output: Path) -> dict:
    log = output / "hle.log"
    if not log.is_file() or "SR-D3 Linux HLE gate PASS" not in log.read_text() or "actual_liblog=PASS" not in log.read_text():
        raise TraceError("SR_E2_VARIADIC_CONTROL: actual HLE/liblog control missing/failed")
    log = output / "variadic-layout.log"
    if not log.is_file() or "variadic-layout PASS" not in log.read_text():
        raise TraceError("SR_E2_VARIADIC_CONTROL: layout control missing/failed")
    p = variadic_fixture_plan()
    calls = buffers = length = 0
    for mode in VARIADIC_MODES:
        log = output / (mode + ".log")
        if not log.is_file() or "PASS" not in log.read_text():
            raise TraceError(f"SR_E2_VARIADIC_CONTROL: {mode} missing/failed")
        trace, raw = output / (mode + ".trace"), output / (mode + ".payload")
        if mode in ("record", "live"):
            rows = [r for r in read_trace(trace, p) if r["kind"] == "call"]
            if len(rows) != (3 if mode == "record" else 2) or any(len(r["arguments"]) != 24 for r in rows):
                raise TraceError("SR_E2_VARIADIC_CONTROL: incomplete words/calls")
            if rows[0]["arguments"][5]["words"] != [0] or any(a["words"] != [0] for a in rows[0]["arguments"][11:]):
                raise TraceError("SR_E2_VARIADIC_CONTROL: unused/padding words were recorded")
            report = materialize_payloads(raw, p, trace, output / (mode + ".payloads.json"))
            calls += len(rows); buffers += report["buffers"]; length += report["bytes"]
        else:
            if list(iter_trace(trace, p))[-1]["name"] != "capture.error":
                raise TraceError("SR_E2_VARIADIC_CONTROL: rejected prefix lacks capture error")
            try: materialize_payloads(raw, p, trace, output / (mode + ".payloads.json"))
            except TraceError: pass
            else: raise TraceError("SR_E2_VARIADIC_CONTROL: rejected prefix was accepted")
            if mode.startswith("live-") and f"actual_effects={int(mode == 'live-corrupt')}" not in log.read_text():
                raise TraceError("SR_E2_VARIADIC_CONTROL: pre-effect/completion distinction lost")
    return {"controls": len(VARIADIC_MODES) + 2, "calls": calls, "buffers": buffers, "bytes": length}


def fixture_plan() -> dict:
    copy = {"index": 0, "symbol": "supplied_copy", "parameters": [
        {"class": cls, "word": i, "width": 1} for i, cls in enumerate(["gptr(inout,bytes)", "gptr(in,bytes)", "int32"])],
        "return_class": "gptr(out,returned_object)", "trace_policy": "always", "sample_limit": 0,
        "buffers": [BufferRule(1, "pre", "arg", a=2).as_record(), BufferRule(0, "post", "arg", a=2).as_record()]}
    sample = dict(copy, index=1, symbol="supplied_sample", parameters=[{"class": "int32", "word": 0, "width": 1}],
                  return_class="int32", trace_policy="sample", sample_limit=1, buffers=[])
    p = {"schema": PLAN_SCHEMA, "schema_version": 1, "boundary_ledger_id": "00" * 32, "imports": [copy, sample]}
    p["trace_plan_id"] = stable_digest(p)
    return p


def api_fixture_plan(kind: str) -> dict:
    """Independent E1 wire shapes for the shared-binding component fixtures."""
    shapes = {
        "file": [("controller_chosen_label", ["gptr(inout,prototype_object)", "int32", "int32", "handle(FILE)"], "int32")],
        "callback": [("sort_contract", ["gptr(inout,object)", "uint32", "uint32", "gfnptr(callback)"], "void"),
                     ("callback_observer", ["uint32"], "int32")],
        "blocking": [("wait_contract", ["gptr(in,object)"], "int32"), ("post_contract", ["gptr(in,object)"], "int32")],
    }
    imports = [{"index": i, "symbol": symbol, "return_class": result, "trace_policy": "always", "sample_limit": 0,
                "parameters": [{"class": cls, "word": word, "width": 1} for word, cls in enumerate(classes)], "buffers": []}
               for i, (symbol, classes, result) in enumerate(shapes[kind])]
    if kind != "blocking":
        imports[0]["buffers"] = [BufferRule(0, phase, "arg_mul_arg", a=1, b=2).as_record() for phase in ("pre", "post")]
    p = {"schema": PLAN_SCHEMA, "schema_version": 1, "boundary_ledger_id": "00" * 32, "imports": imports}
    p["trace_plan_id"] = stable_digest(p)
    return p


def check_api(output: Path, *, variadic: bool = False) -> dict:
    expected = {mode: "shared-api PASS" for mode in API_MODES[:6]}
    expected.update({"math": "softfp_math_functions=7 vectors=70", "file": "file_vectors=350",
                     "query": "query_vectors=10 actual_egl=yes", "live-0": "outcome=verified",
                     "live-blocking": "actual_blocking=1 concurrent_post=1 verified=2", "observe": "native-observation=PASS"})
    expected.update({f"live-{i}": "outcome=rejected" for i in (1, 2, 3)})
    for mode in API_MODES:
        log = output / (mode + ".log")
        if not log.is_file() or expected[mode] not in log.read_text():
            return {"decision": "STOP", "gate": "native_API_controls", "stage": mode}
    total_buffers = total_bytes = calls = 0
    for prefix, kind, count in (("stream", "file", 1), ("live-0", "callback", 2), ("live-blocking", "blocking", 2)):
        p = api_fixture_plan(kind)
        write_json(output / (prefix + ".plan.json"), p)
        trace = output / (prefix + ".trace")
        rows = read_trace(trace, p)
        live = [row for row in rows if row["kind"] == "call"]
        if len(live) != count or (kind == "file" and live[0]["result"] != [1, 0]):
            raise TraceError("SR_E2_API_CONTROL: actual call count/result differs")
        report = materialize_payloads(output / (prefix + ".payload"), p, trace, output / (prefix + ".payloads.json"))
        wanted = {"file": (1, 4), "callback": (1, 2), "blocking": (0, 0)}[kind]
        if (report["buffers"], report["bytes"]) != wanted:
            raise TraceError("SR_E2_API_CONTROL: exact payload coverage differs")
        total_buffers += report["buffers"]; total_bytes += report["bytes"]; calls += count
    p = api_fixture_plan("callback")
    for i in (1, 2, 3):
        prefix = f"live-{i}"
        trace = output / (prefix + ".trace")
        if list(iter_trace(trace, p))[-1]["name"] != "capture.error":
            raise TraceError("SR_E2_API_CONTROL: rejected prefix lacks capture error")
        try: materialize_payloads(output / (prefix + ".payload"), p, trace, output / (prefix + ".payloads.json"))
        except TraceError: pass
        else: raise TraceError("SR_E2_API_CONTROL: rejected prefix was accepted")
    extra = check_variadic(output) if variadic else {"controls": 0, "calls": 0, "buffers": 0, "bytes": 0}
    report = {"decision": "PASS", "controls": len(API_MODES) + extra["controls"], "decoded_calls": calls + extra["calls"],
              "post_buffers": total_buffers + extra["buffers"], "post_bytes": total_bytes + extra["bytes"], "game_replay": "NOT_RUN"}
    write_json(output / "decode-report.json", report)
    return report


def ingest(payload: bytes, output: Path, *, shared_api: bool = False, variadic: bool = False) -> dict:
    if variadic and not shared_api: raise TraceError("SR_E2_BACKEND_TRANSFER: variadic controls require shared API mode")
    if output.exists() or len(payload) > LIMIT:
        raise TraceError("SR_E2_BACKEND_TRANSFER: fresh bounded capture required")
    allowed = {f"capture/{m}.{suffix}" for m in MODES for suffix in
               ("trace", "payload.bin", "context.bin", "divergence.json", "log")}
    allowed |= {"capture/byte-api.log", "capture/sandbox.bin"}
    if shared_api:
        allowed = {f"capture/{m}.log" for m in API_MODES} | {"capture/stream"}
        allowed |= {f"capture/{m}.{suffix}" for m in ("stream", "live-0", "live-1", "live-2", "live-3", "live-blocking")
                    for suffix in ("trace", "payload")}
        if variadic:
            allowed |= {f"capture/{m}.{suffix}" for m in VARIADIC_MODES for suffix in ("trace", "payload", "log")}
            allowed.add("capture/variadic-layout.log")
            allowed.add("capture/hle.log")
    files = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            total = 0
            for member in archive:
                if member.isdir() and member.name.rstrip("/") == "capture": continue
                if not member.isfile() or member.name not in allowed or member.name in files:
                    raise TraceError("SR_E2_BACKEND_TRANSFER: unexpected/unsafe/duplicate member")
                total += member.size
                if member.size < 0 or total > LIMIT: raise TraceError("SR_E2_BACKEND_TRANSFER: expanded limit exceeded")
                stream = archive.extractfile(member)
                if stream is None: raise TraceError("SR_E2_BACKEND_TRANSFER: missing member bytes")
                files[member.name] = stream.read()
                if len(files[member.name]) != member.size: raise TraceError("SR_E2_BACKEND_TRANSFER: truncated member")
    except (tarfile.TarError, EOFError) as exc:
        raise TraceError("SR_E2_BACKEND_TRANSFER: invalid archive") from exc
    output.mkdir(parents=True)
    (output / "device-capture.tar.gz").write_bytes(payload)
    for name, data in files.items():
        with (output / Path(name).name).open("xb") as stream: stream.write(data)
    if shared_api: return check_api(output, variadic=variadic)
    p = fixture_plan()
    write_json(output / "trace-plan.json", p)
    completed = 0
    for mode in MODES:
        log = output / (mode + ".log")
        if not log.is_file() or "PASS" not in log.read_text():
            return {"decision": "STOP", "gate": "native_controls", "stage": mode, "completed": completed}
        trace, raw = output / (mode + ".trace"), output / (mode + ".payload.bin")
        if mode in SUCCESS:
            rows = read_trace(trace, p)
            materialize_payloads(raw, p, trace, output / (mode + ".payloads.json"))
            ctx = output / (mode + ".context.bin")
            target = output / (mode + ".context.json")
            if mode == "unknown-context":
                try: materialize_context(ctx, p, trace, target)
                except TraceError as exc:
                    if "CONTEXT_REQUIRED" not in str(exc): raise
                else: raise TraceError("SR_E2_BACKEND_CONTROL: unknown PC was accepted")
            else: materialize_context(ctx, p, trace, target)
            if mode == "record" and (len(rows) != 6 or [r["sequence"] for r in rows] != list(range(6))):
                raise TraceError("SR_E2_BACKEND_CONTROL: sample/marker sequence differs")
        elif mode == "invalid-contract":
            if trace.exists() or raw.exists(): raise TraceError("SR_E2_BACKEND_CONTROL: malformed metadata created files")
        else:
            if list(iter_trace(trace, p))[-1]["name"] != "capture.error":
                raise TraceError("SR_E2_BACKEND_CONTROL: rejected E1 prefix lacks error")
            try: read_trace(trace, p)
            except TraceError: pass
            else: raise TraceError("SR_E2_BACKEND_CONTROL: failed E1 was accepted")
        if mode in {"arguments", "prepare-mismatch", "complete-mismatch"}:
            d = json.loads((output / (mode + ".divergence.json")).read_text())
            if (d["decision"] != "DIVERGENCE" or d["candidate"]["guest_pc"] != 0x1010 or
                d["candidate"]["guest_backtrace"] != [0x1010, 0x2020] or
                d["candidate"]["words"][0] != 512 or d["reference"]["words"][0] != 128):
                raise TraceError("SR_E2_BACKEND_CONTROL: first divergence/context differs")
        completed += 1
    if "vectors=102" not in (output / "byte-api.log").read_text():
        raise TraceError("SR_E2_BACKEND_CONTROL: byte operation census differs")
    report = {"decision": "PASS", "recorder_controls": completed, "byte_vectors": 102,
              "game_replay": "NOT_RUN", "exact_pc_promotion": "NOT_APPLICABLE_TO_HOST_FIXTURES"}
    write_json(output / "decode-report.json", report)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--shared-api", action="store_true", help="shared live/API component archive instead of recorder controls")
    parser.add_argument("--variadic", action="store_true", help="require the additional eleven predeclared variadic/native-format controls")
    args = parser.parse_args()
    try:
        encoded = sys.stdin.buffer.read(LIMIT * 2 + 1)
        payload = base64.b64decode(b"".join(encoded.split()), validate=True)
        report = ingest(payload, args.output_dir, shared_api=args.shared_api, variadic=args.variadic)
        print("sr-e2-backend-decode " + " ".join(f"{k}={v}" for k, v in report.items()))
        return 0 if report["decision"] == "PASS" else 2
    except (OSError, ValueError, TraceError, KeyError) as exc:
        print(str(exc), file=sys.stderr); return 2


if __name__ == "__main__": raise SystemExit(main())
