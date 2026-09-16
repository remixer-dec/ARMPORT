"""Deterministic framed helper fixture for Task 7B bridge tests.

It is intentionally not a Dynarmic implementation.  It exercises the process
and wire contract with a tiny, controllable endpoint and never emits protocol
data on stderr/stdout outside length-prefixed frames.
"""

from __future__ import annotations

import json
import platform
import struct
import sys
import time


PROTOCOL_SCHEMA_VERSION = 1
CONTRACT_VERSION = "dynarmic-bridge-v1"


def _frame(value: dict) -> bytes:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return struct.pack(">I", len(payload)) + payload


def _read_frame() -> dict | None:
    header = sys.stdin.buffer.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise SystemExit("truncated fixture frame")
    (size,) = struct.unpack(">I", header)
    payload = sys.stdin.buffer.read(size)
    if len(payload) != size:
        raise SystemExit("truncated fixture payload")
    value = json.loads(payload.decode())
    if not isinstance(value, dict):
        raise SystemExit("fixture frame is not an object")
    return value


def _handshake() -> dict:
    machine = platform.machine().lower()
    host = "aarch64" if machine in {"aarch64", "arm64"} else "x86_64" if machine in {"x86_64", "amd64"} else machine
    return {
        "protocol_schema_version": PROTOCOL_SCHEMA_VERSION,
        "contract_version": CONTRACT_VERSION,
        "helper_build": "fixture-bridge-build-v1",
        "upstream_revision": "fixture-no-upstream",
        "host_architecture": host,
        "supported_operations": ["execute_a32"],
        "guest_modes": ["arm"],
        "architecture_versions": ["v7"],
        "observations": ["registers", "cpsr", "fpscr", "exit", "fault"],
        "limits": {
            "source_bytes": 4096,
            "mapped_bytes": 65536,
            "operation_count": 4096,
            "output_bytes": 1048576,
            "guest_steps": 100000,
            "wall_time_ms": 30000,
        },
        "translation_profiles": ["compat32"],
        "features": {
            "flags": True,
            "fpscr": True,
            "vector_state": False,
            "memory_effects": False,
            "faults": True,
            "callbacks": False,
            "origin_instrumentation": False,
        },
    }


def main() -> int:
    if "--malformed-handshake" in sys.argv[1:]:
        sys.stdout.buffer.write(_frame({}))
        sys.stdout.buffer.flush()
        return 0
    sys.stdout.buffer.write(_frame(_handshake()))
    sys.stdout.buffer.flush()
    while True:
        request = _read_frame()
        if request is None:
            return 0
        status = str(request.get("payload", {}).get("fixture_status", "ok"))
        if status == "sleep":
            time.sleep(1)
            status = "ok"
        payload = {"fixture": True}
        if status == "unsupported":
            payload.update(reason_code="FIXTURE_UNSUPPORTED", label="fixture decline")
        elif status == "invalid_request":
            payload.update(reason_code="FIXTURE_INVALID_REQUEST", label="fixture rejected request")
        elif status == "internal_error":
            payload.update(reason_code="FIXTURE_INTERNAL_ERROR", label="fixture internal failure")
        elif status == "execution_fault":
            payload["fault"] = {"kind": "fixture_fault", "pc": 0}
        elif status not in {"ok", "trailing"}:
            payload.update(reason_code="FIXTURE_UNKNOWN_STATUS", label="fixture status is invalid")
            status = "internal_error"
        response_status = "ok" if status == "trailing" else status
        response = {
            "protocol_schema_version": PROTOCOL_SCHEMA_VERSION,
            "contract_version": CONTRACT_VERSION,
            "operation": request.get("operation"),
            "request_label": request.get("request_label"),
            "status": response_status,
            "payload": payload,
        }
        sys.stdout.buffer.write(_frame(response))
        if status == "trailing":
            sys.stdout.buffer.write(b"trailing")
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    raise SystemExit(main())
