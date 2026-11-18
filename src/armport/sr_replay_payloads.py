"""Replay bytes alongside an unchanged E1 trace.

One sidecar is bound to the complete trace and plan. Buffer integrity uses the
digests already required by E1; there are no new per-record identities.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import struct
from pathlib import Path
from types import MappingProxyType
from typing import Mapping, Sequence, Any

from .io import sha256_file
from .sr_trace import TraceError

PAYLOAD_SCHEMA = "armport_sr_e2_payloads_v1"
MAX_PAYLOAD_BYTES = 32 * 1024 * 1024
MAX_SIDECAR_BYTES = 64 * 1024 * 1024
BufferKey = tuple[int, int, int, str]  # reference thread, sequence, argument, phase
RAW_HEADER = struct.Struct("<8s32sII")
RAW_ROW = struct.Struct("<IQBBHII")
RAW_ROW_MAGIC = 0x31594150
RAW_END_MAGIC = 0x444e4550


def _buffers(records: Sequence[Mapping[str, Any]]) -> dict[BufferKey, Mapping[str, Any]]:
    return {(r["thread"], r["sequence"], b["argument"], b["phase"]): b
            for r in records for b in r["buffers"]}


def required_payload_keys(plan: Mapping[str, Any], records: Sequence[Mapping[str, Any]]) -> set[BufferKey]:
    expected = {(r["thread"], r["sequence"], b["argument"], "post")
                for r in records for b in r["buffers"] if b["phase"] == "post"}
    if plan.get("replay_capture", {}).get("pre_format_payloads") is True:
        formats = {m["symbol"]: m["variadic"]["format_argument"] for m in plan["imports"] if m.get("variadic")}
        expected.update((r["thread"], r["sequence"], formats[r["name"]], "pre")
                        for r in records if r["kind"] == "call" and r["name"] in formats)
    return expected


def _validate(data: Mapping[BufferKey, bytes], records: Sequence[Mapping[str, Any]]) -> None:
    expected = _buffers(records)
    total = 0
    for key, value in data.items():
        if (not isinstance(key, tuple) or len(key) != 4 or
                any(type(v) is not int for v in key[:3]) or key not in expected or type(value) is not bytes):
            raise TraceError("SR_E2_PAYLOAD: invalid/unknown buffer coordinate or bytes")
        total += len(value)
        if total > MAX_PAYLOAD_BYTES:
            raise TraceError("SR_E2_PAYLOAD_LIMIT: payload bytes exceed bound")
        buffer = expected[key]
        if (buffer["flags"] or len(value) != buffer["length"] or
                hashlib.sha256(value).hexdigest() != buffer["sha256"]):
            raise TraceError("SR_E2_PAYLOAD_BINDING: bytes differ from captured buffer")


def write_payloads(path: Path, plan: Mapping[str, Any], trace: Path,
                   data: Mapping[BufferKey, bytes]) -> None:
    """Validate then exclusively write captured bytes; never manufacture them."""
    from .sr_replay import read_trace

    _validate(data, read_trace(trace, plan))
    body = {"schema": PAYLOAD_SCHEMA, "trace_plan_id": plan["trace_plan_id"],
            "trace_sha256": sha256_file(trace), "buffers": [
                {"thread": t, "sequence": s, "argument": a, "phase": p,
                 "data_base64": base64.b64encode(data[t, s, a, p]).decode("ascii")}
                for t, s, a, p in sorted(data)]}
    encoded = (json.dumps(body, sort_keys=True, separators=(",", ":")) + "\n").encode()
    if len(encoded) > MAX_SIDECAR_BYTES:
        raise TraceError("SR_E2_PAYLOAD_LIMIT: sidecar exceeds bound")
    with path.open("xb") as stream:
        stream.write(encoded)


def load_payloads(path: Path, plan: Mapping[str, Any], trace_id: str,
                  records: Sequence[Mapping[str, Any]]) -> Mapping[BufferKey, bytes]:
    """Return immutable, indexed bytes. Missing bytes remain missing."""
    if path.stat().st_size > MAX_SIDECAR_BYTES:
        raise TraceError("SR_E2_PAYLOAD_LIMIT: sidecar exceeds bound")
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise TraceError("SR_E2_PAYLOAD: duplicate JSON field")
            result[key] = value
        return result
    try:
        body = json.loads(path.read_text(), object_pairs_hook=unique_fields)
        if (not isinstance(body, dict) or set(body) != {"schema", "trace_plan_id", "trace_sha256", "buffers"} or
                body["schema"] != PAYLOAD_SCHEMA or body["trace_plan_id"] != plan["trace_plan_id"] or
                body["trace_sha256"] != trace_id or not isinstance(body["buffers"], list)):
            raise TraceError("SR_E2_PAYLOAD_BINDING: sidecar does not match reference trace/plan")
        data = {}
        total = 0
        for item in body["buffers"]:
            if not isinstance(item, dict) or set(item) != {"thread", "sequence", "argument", "phase", "data_base64"}:
                raise TraceError("SR_E2_PAYLOAD: malformed buffer entry")
            key = (item["thread"], item["sequence"], item["argument"], item["phase"])
            if any(type(v) is not int for v in key[:3]) or key[3] not in {"pre", "post"} or key in data:
                raise TraceError("SR_E2_PAYLOAD: duplicate/invalid buffer coordinate")
            value = base64.b64decode(item["data_base64"], validate=True)
            total += len(value)
            if total > MAX_PAYLOAD_BYTES:
                raise TraceError("SR_E2_PAYLOAD_LIMIT: payload bytes exceed bound")
            data[key] = value
        _validate(data, records)
    except (ValueError, TypeError, KeyError, binascii.Error) as exc:
        raise TraceError("SR_E2_PAYLOAD: malformed sidecar") from exc
    return MappingProxyType(data)


def materialize_payloads(raw: Path, plan: Mapping[str, Any], trace: Path, output: Path) -> dict[str, Any]:
    """Accept only a bounded, finalized stream with exact required buffer coverage.

    Raw bytes and E1 are paired by existing buffer digests/coordinates. The output
    uses the existing complete-artifact trace binding, without nested identities.
    Controller retrieval independently requires a stopped, error-free session.
    """
    from .sr_replay import read_trace

    if raw.stat().st_size > MAX_SIDECAR_BYTES:
        raise TraceError("SR_E2_PAYLOAD_LIMIT: native capture exceeds bound")
    records = read_trace(trace, plan)
    data: dict[BufferKey, bytes] = {}
    total = 0
    with raw.open("rb") as stream:
        header = stream.read(RAW_HEADER.size)
        if len(header) != RAW_HEADER.size:
            raise TraceError("SR_E2_PAYLOAD_CAPTURE: short native header")
        magic, ledger, version, reserved = RAW_HEADER.unpack(header)
        if magic != b"SRE2PAY1" or ledger.hex() != plan["boundary_ledger_id"] or version != 1 or reserved:
            raise TraceError("SR_E2_PAYLOAD_BINDING: native capture header differs")
        while True:
            prefix = stream.read(RAW_ROW.size)
            if len(prefix) != RAW_ROW.size:
                raise TraceError("SR_E2_PAYLOAD_CAPTURE: missing final marker or truncated row")
            thread, sequence, argument, phase, reserved, length, magic = RAW_ROW.unpack(prefix)
            if magic == RAW_END_MAGIC:
                if any((thread, sequence, argument, phase, reserved, length)) or stream.read(1):
                    raise TraceError("SR_E2_PAYLOAD_CAPTURE: malformed final marker/trailing bytes")
                break
            key = (thread, sequence, argument, "pre" if phase == 1 else "post")
            total += length
            if (magic != RAW_ROW_MAGIC or not thread or argument >= 24 or phase not in (1, 2) or reserved or
                    key in data or total > MAX_PAYLOAD_BYTES):
                raise TraceError("SR_E2_PAYLOAD_CAPTURE: invalid/duplicate/oversized native row")
            value = stream.read(length)
            if len(value) != length:
                raise TraceError("SR_E2_PAYLOAD_CAPTURE: truncated native bytes")
            data[key] = value
    if data.keys() != required_payload_keys(plan, records):
        raise TraceError("SR_E2_PAYLOAD_CAPTURE: native payload coverage incomplete/orphaned")
    _validate(data, records)
    write_payloads(output, plan, trace, data)
    return {"decision": "PASS", "buffers": len(data), "bytes": total}
