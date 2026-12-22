"""Materialize actual native context, bound to the completed E1 artifact."""
from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Mapping, Any

from .io import sha256_file
from .sr_replay_trace import read_trace
from .sr_trace import TraceError

HEADER = struct.Struct("<8s32sII")
ROW = struct.Struct("<IQIIII32I")
ROW_MAGIC = 0x31585443
END_MAGIC = 0x444E4543
MAX_CONTEXT_BYTES = 48 + 1_000_000 * ROW.size + ROW.size + 32


def materialize_context(raw: Path, plan: Mapping[str, Any], trace: Path, output: Path) -> dict:
    if raw.stat().st_size > MAX_CONTEXT_BYTES:
        raise TraceError("SR_E2_CONTEXT_LIMIT: native context stream too large")
    records = read_trace(trace, plan)
    expected = {(r["thread"], r["sequence"]) for r in records if r["kind"] == "call"}
    context = {}
    trace_id = sha256_file(trace)
    with raw.open("rb") as stream:
        header = stream.read(HEADER.size)
        if len(header) != HEADER.size:
            raise TraceError("SR_E2_CONTEXT_CAPTURE: short native header")
        magic, ledger, version, reserved = HEADER.unpack(header)
        if magic != b"SRE2CTX1" or ledger.hex() != plan["boundary_ledger_id"] or version != 1 or reserved:
            raise TraceError("SR_E2_CONTEXT_BINDING: native header differs")
        while True:
            prefix = stream.read(ROW.size)
            if len(prefix) != ROW.size:
                raise TraceError("SR_E2_CONTEXT_CAPTURE: missing final marker/truncated row")
            thread, seq, pc, count, truncated, magic, *frames = ROW.unpack(prefix)
            if magic == END_MAGIC:
                digest = stream.read(32)
                if any((thread, seq, pc, count, truncated, *frames)) or len(digest) != 32 or stream.read(1):
                    raise TraceError("SR_E2_CONTEXT_CAPTURE: invalid final marker/trailing bytes")
                if digest.hex() != trace_id:
                    raise TraceError("SR_E2_CONTEXT_BINDING: completed E1 artifact differs")
                break
            key = thread, seq
            if magic != ROW_MAGIC or key not in expected or key in context or count > 32 or truncated > 1 or any(frames[count:]):
                raise TraceError("SR_E2_CONTEXT_CAPTURE: invalid coordinate/depth/padding")
            if not pc or not count or frames[0] != pc or any(not f or f & 1 for f in frames[:count]):
                raise TraceError("SR_E2_CONTEXT_REQUIRED: actual mapped PC and backtrace required")
            context[key] = {"thread": thread, "sequence": seq, "guest_pc": pc,
                            "guest_backtrace": frames[:count], "backtrace_truncated": bool(truncated),
                            "backtrace_source": "canonical_host_frame_chain"}
    if set(context) != expected:
        raise TraceError("SR_E2_CONTEXT_CAPTURE: exact call coverage required")
    body = {"schema": "armport_sr_e2_context_v1", "trace_sha256": trace_id,
            "records": [context[k] for k in sorted(context)]}
    with output.open("x") as stream:
        json.dump(body, stream, separators=(",", ":"), sort_keys=True)
        stream.write("\n")
    return {"decision": "PASS", "calls": len(context),
            "truncated_backtraces": sum(c["backtrace_truncated"] for c in context.values())}
