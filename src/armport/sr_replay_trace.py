"""Validated E2 trace reading, writing and record comparison."""

from __future__ import annotations

import hashlib
import struct
from collections import defaultdict
from pathlib import Path
from typing import Any, Mapping, Sequence

from .sr_trace import (
    BUFFER, EVENT_NAMES, HEADER, HEADER_MAGIC, RECORD, RECORD_END, RECORD_MAGIC, TraceError,
    _pointer_class, iter_trace,
)


MAX_TRACE_BYTES = 512 * 1024 * 1024
MAX_RECORDS = 1_000_000


def _uint(value: Any, bits: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value < 1 << bits:
        raise TraceError(f"SR_E2_RECORD: invalid {label}")
    return value


def trace_imports(plan: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    result = {}
    for index, meta in enumerate(plan["imports"]):
        name = meta["symbol"]
        if meta["index"] != index or name in result:
            raise TraceError("SR_E2_PLAN: duplicate import or noncanonical index")
        occupied: set[int] = set()
        for parameter in meta["parameters"]:
            word, width = parameter["word"], parameter["width"]
            _uint(word, 8, "argument word")
            if width not in (1, 2) or word + width > 24 or occupied.intersection(range(word, word + width)):
                raise TraceError("SR_E2_PLAN: invalid argument layout")
            occupied.update(range(word, word + width))
        result[name] = meta
        v = meta.get("variadic")
        if v is not None:
            if (not isinstance(v, dict) or set(v) != {"mode", "format_argument", "first_word", "word_limit"} or
                    v["mode"] not in {"printf", "scanf"} or v["word_limit"] != 24 or
                    type(v["format_argument"]) is not int or type(v["first_word"]) is not int or
                    not 0 <= v["format_argument"] < len(meta["parameters"]) or not 0 < v["first_word"] < 24 or
                    meta["parameters"][v["format_argument"]]["width"] != 1 or
                    meta["parameters"][v["format_argument"]]["word"] >= v["first_word"] or
                    [p["word"] for p in meta["parameters"] if p["word"] >= v["first_word"]] != list(range(v["first_word"], 24)) or
                    any(p["width"] != 1 or not p["class"].startswith("varargs(") for p in meta["parameters"] if p["word"] >= v["first_word"])):
                raise TraceError("SR_E2_PLAN: invalid bounded variadic ABI")
    return result


def read_trace(path: Path, plan: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Add E2 sequence/capture validation to the existing E1 decoder."""
    if path.stat().st_size > MAX_TRACE_BYTES:
        raise TraceError("SR_E2_TRACE_LIMIT: trace exceeds the bounded reader")
    trace_imports(plan)
    records = []
    sequences: dict[int, set[int]] = defaultdict(set)
    for record in iter_trace(path, plan):
        if len(records) >= MAX_RECORDS:
            raise TraceError("SR_E2_TRACE_LIMIT: too many records")
        thread, sequence = record["thread"], record["sequence"]
        if not thread or sequence in sequences[thread]:
            raise TraceError("SR_E2_SEQUENCE: zero thread or duplicate sequence")
        if record["flags"] or record["name"] == "capture.error" or any(b["flags"] for b in record["buffers"]):
            raise TraceError("SR_E2_CAPTURE: incomplete capture cannot be compared or replayed")
        sequences[thread].add(sequence)
        records.append(record)
    if not records:
        raise TraceError("SR_E2_TRACE_EMPTY: no records")
    for values in sequences.values():
        if min(values) != 0 or max(values) != len(values) - 1:
            raise TraceError("SR_E2_SEQUENCE: noncontiguous per-thread sequence")
    return records


def write_trace(path: Path, plan: Mapping[str, Any], records: Sequence[Mapping[str, Any]],
                *, start_ns: int = 0) -> None:
    """Write the SAME binary schema as E1, exclusively to a new artifact."""
    imports = trace_imports(plan)
    chunks = [HEADER.pack(HEADER_MAGIC, 1, HEADER.size, 0,
                          bytes.fromhex(plan["boundary_ledger_id"]), _uint(start_ns, 64, "start"),
                          len(imports), 0)]
    if not records or len(records) > MAX_RECORDS:
        raise TraceError("SR_E2_RECORD: empty or oversized record collection")
    seen: dict[int, set[int]] = defaultdict(set)
    total = HEADER.size
    for record in records:
        thread = _uint(record["thread"], 32, "thread")
        sequence = _uint(record["sequence"], 64, "sequence")
        if not thread or sequence in seen[thread]:
            raise TraceError("SR_E2_SEQUENCE: zero thread or duplicate sequence")
        seen[thread].add(sequence)
        kind, name = record["kind"], record["name"]
        if kind == "call" and name in imports:
            meta = imports[name]
            parameters = meta["parameters"]
            arguments = record["arguments"]
            if len(arguments) != len(parameters):
                raise TraceError("SR_E2_ARGUMENTS: argument count differs")
            words = [0] * max((p["word"] + p["width"] for p in parameters), default=0)
            for parameter, argument in zip(parameters, arguments, strict=True):
                if argument["class"] != parameter["class"] or len(argument["words"]) != parameter["width"]:
                    raise TraceError("SR_E2_ARGUMENTS: argument type/width differs")
                words[parameter["word"]:parameter["word"] + parameter["width"]] = [
                    _uint(w, 32, "argument") for w in argument["words"]]
            index, record_kind = meta["index"], 0
        elif kind == "event" and name in EVENT_NAMES.values():
            index = next(k for k, v in EVENT_NAMES.items() if v == name)
            record_kind, words = 1, []
            if record["arguments"] or record["buffers"]:
                raise TraceError("SR_E2_EVENT: event has call payload")
        else:
            raise TraceError("SR_E2_RECORD: unknown import/event")
        buffers = record["buffers"]
        if len(buffers) > 16:
            raise TraceError("SR_E2_BUFFERS: too many buffers")
        payload = struct.pack(f"<{len(words)}I", *words)
        buffer_keys = set()
        for buffer in buffers:
            arg, phase = _uint(buffer["argument"], 8, "buffer argument"), buffer["phase"]
            if kind != "call" or arg >= len(parameters) or arg < 0 or phase not in {"pre", "post"} or (arg, phase) in buffer_keys:
                raise TraceError("SR_E2_BUFFERS: invalid buffer coordinate")
            buffer_keys.add((arg, phase))
            digest = bytes.fromhex(buffer["sha256"])
            if len(digest) != 32:
                raise TraceError("SR_E2_BUFFERS: invalid buffer identity")
            payload += BUFFER.pack(arg, 1 if phase == "pre" else 2,
                                   _uint(buffer.get("flags", 0), 16, "buffer flags"),
                                   _uint(buffer["length"], 32, "buffer length"), digest)
        result = record["result"]
        if len(result) != 2:
            raise TraceError("SR_E2_RECORD: result requires two guest words")
        size = RECORD.size + len(payload) + 4
        chunks.append(RECORD.pack(RECORD_MAGIC, size, record_kind,
                                 _uint(record.get("flags", 0), 8, "flags"), thread, sequence,
                                 index, len(words), len(buffers), 0,
                                 *[_uint(w, 32, "result") for w in result],
                                 _uint(record["errno"] & 0xffffffff, 32, "errno"),
                                 _uint(record.get("timestamp_ns", 0), 64, "timestamp")) +
                      payload + struct.pack("<I", RECORD_END))
        total += size
        if total > MAX_TRACE_BYTES:
            raise TraceError("SR_E2_TRACE_LIMIT: trace exceeds writer limit")
    if any(min(values) != 0 or max(values) != len(values) - 1 for values in seen.values()):
        raise TraceError("SR_E2_SEQUENCE: noncontiguous per-thread sequence")
    # Validation precedes creating the artifact; no overwrite or partial success.
    with path.open("xb") as stream:
        stream.write(b"".join(chunks))


def buffer_record(argument: int, phase: str, data: bytes) -> dict[str, Any]:
    # The buffer digest is required by the existing trace wire contract.
    return {"argument": argument, "phase": phase, "flags": 0,
            "length": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class _Pointers:
    """Injective address correspondence; preserves aliasing across args/results."""
    def __init__(self) -> None:
        self.forward: dict[tuple[str, int], int] = {}
        self.reverse: dict[tuple[str, int], int] = {}

    def equal(self, cls: str, left: int, right: int) -> bool:
        if not left or not right:
            return left == right
        domain = cls if cls.startswith("handle(") else "function" if cls.startswith("gfnptr(") else "memory"
        a, b = (domain, left), (domain, right)
        if a in self.forward or b in self.reverse:
            return self.forward.get(a) == right and self.reverse.get(b) == left
        self.forward[a], self.reverse[b] = right, left
        return True


def _difference(left: Mapping[str, Any], right: Mapping[str, Any], pointers: _Pointers,
                *, results: bool = True, output_mask: Mapping[str, Any] | None = None) -> str | None:
    if (left["kind"], left["name"]) != (right["kind"], right["name"]):
        return "call_order"
    if len(left["arguments"]) != len(right["arguments"]):
        return "arguments"
    for a, b in zip(left["arguments"], right["arguments"], strict=True):
        if a["class"] != b["class"] or len(a["words"]) != len(b["words"]):
            return "argument_type"
        if _pointer_class(a["class"]):
            if not pointers.equal(a["class"], a["words"][0], b["words"][0]):
                return "pointer_alias"
        elif a["words"] != b["words"]:
            return "arguments"
    a_buffers = sorted(left["buffers"], key=lambda b: (b["argument"], b["phase"]))
    b_buffers = sorted(right["buffers"], key=lambda b: (b["argument"], b["phase"]))
    if not results:
        a_buffers = [b for b in a_buffers if b["phase"] == "pre"]
        b_buffers = [b for b in b_buffers if b["phase"] == "pre"]
    elif output_mask:
        # Keep argument, phase, flags and length. Only source-proven varying
        # POST contents may differ; PRE data and missing buffers remain errors.
        masked = set(output_mask['post_buffers'])
        def compared_buffer(b):
            return {k: v for k, v in b.items() if not
                    (k == 'sha256' and b['phase'] == 'post' and b['argument'] in masked)}
        a_buffers = [compared_buffer(b) for b in a_buffers]
        b_buffers = [compared_buffer(b) for b in b_buffers]
    if a_buffers != b_buffers:
        return "buffers"
    if results:
        if left["return_class"] != right["return_class"]:
            return "result_type"
        if _pointer_class(left["return_class"]):
            if not pointers.equal(left["return_class"], left["result"][0], right["result"][0]):
                return "pointer_alias"
        elif (len(left['result']) != len(right['result']) or
              any(a != b for i, (a, b) in enumerate(zip(left['result'], right['result']))
                  if not output_mask or i not in output_mask['result_words'])):
            return "result"
        if left["errno"] != right["errno"] and not (output_mask and output_mask['errno']):
            return "errno"
    # Timestamp is capture timing, not a guest-return value. Clock API results
    # and their output buffers still compare exactly.
    return None
