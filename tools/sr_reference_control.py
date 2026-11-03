#!/usr/bin/env python3
"""Control SR-E1 reference capture through the on-phone worker API."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import sys
import time
import uuid
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


DEFAULT_ENDPOINT = os.environ.get("ARMPORT_ENDPOINT")
MAX_CHUNK = 256 * 1024
OPERATION_TIMEOUT_SECONDS = 120


class ControlError(RuntimeError):
    pass


class TransportError(ControlError):
    """A lost response may still represent a completed remote operation."""


class Client:
    def __init__(self, endpoint: str, token: str) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.token = token

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        payload = None if body is None else json.dumps(
            body, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        ).encode("ascii")
        request = Request(
            self.endpoint + path,
            data=payload,
            method=method,
            headers={
                "Accept": "application/json",
                "Authorization": f"Bearer {self.token}",
                **({"Content-Type": "application/json"} if payload is not None else {}),
            },
        )
        try:
            with urlopen(request, timeout=15) as response:
                value = json.load(response)
        except HTTPError as error:
            try:
                value = json.loads(error.read())
                detail = f"{value.get('reason_code', 'HTTP_ERROR')}: {value.get('short_label', 'request failed')}"
            except Exception:
                detail = f"HTTP {error.code}"
            finally:
                error.close()
            raise ControlError(detail) from error
        except (URLError, OSError) as error:
            raise TransportError(f"worker unavailable: {getattr(error, 'reason', error)}") from error
        if not isinstance(value, dict):
            raise ControlError("worker returned a non-object response")
        return value


def compact_installation(value: dict[str, Any]) -> str:
    return " ".join(f"{key}={value[key]}" for key in (
        "installed", "activity_available", "native_library", "native_library_packaged",
        "read_external_storage_granted", "write_external_storage_granted") if key in value)


def compact_status(value: dict[str, Any]) -> str:
    session = value.get("session") if "session" in value else value
    if session is None:
        installation = compact_installation(value.get("reference_installation") or {})
        return f"session=none accessibility_ready={int(bool(value.get('accessibility_ready')))}" + (
            f" {installation}" if installation else "")
    trace = session.get("trace") or {}
    fields = [
        f"session={session.get('session_id', 'unknown')}",
        f"scenario={session.get('scenario', 'unknown')}",
        f"state={session.get('state', 'unknown')}",
        f"actions={session.get('actions_completed', 0)}/{session.get('actions_submitted', 0)}",
        f"accessibility_ready={int(bool(session.get('accessibility_ready')))}",
    ]
    if trace:
        fields.extend((
            f"trace_bytes={trace.get('bytes', 0)}",
            f"paused={int(bool(trace.get('paused')))}",
            f"full={int(bool(trace.get('full')))}",
            f"capture_errors={trace.get('capture_errors', 0)}",
        ))
    if session.get("failure"):
        fields.append(f"failure={session['failure']}")
    for key in ("startup_stage", "stop_stage", "failure_reason"):
        if session.get(key): fields.append(f"{key}={session[key]}")
    if "game_process_ended" in session:
        fields.append(f"game_process_ended={int(session['game_process_ended'] is True)}")
    installation = compact_installation(session.get("reference_installation") or {})
    if installation: fields.append(installation)
    return " ".join(fields)


def load_actions(path: Path) -> list[dict[str, Any]]:
    value = json.loads(path.read_text(encoding="utf-8"))
    actions = value.get("actions") if isinstance(value, dict) else None
    if not isinstance(actions, list):
        raise ControlError("action file must contain an actions array")
    return actions


def wait_reference_state(client: Client, session_id: str, state: str, initial: dict[str, Any] | None,
                         *, monotonic=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    """Poll the owned asynchronous operation, not one long HTTP request.

    IDs are declared before START; even a lost acknowledgement never permits
    adopting or stopping an unrelated worker session. No START retry occurs.
    """
    deadline = monotonic() + OPERATION_TIMEOUT_SECONDS
    value = initial
    owned = False
    while True:
        if value is not None:
            session = value.get("session") if "session" in value else value
            if session is not None:
                if not isinstance(session, dict) or session.get("session_id") != session_id:
                    raise ControlError("worker session does not match the requested identity")
                owned = True
                if session.get("state") == state:
                    return session
                if session.get("state") == "failed":
                    raise ControlError("reference operation failed: " + compact_status(session))
                if session.get("state") not in {"starting", "stopping"}:
                    raise ControlError("unexpected reference state: " + compact_status(session))
        if monotonic() >= deadline:
            if state == "running" and owned:
                # STOP is queued behind startup on the worker, not rejected
                # while launch is pending. Never leave an acknowledged launch
                # unmanaged just because the observation was cancelled.
                try:
                    client.request("POST", "/v1/sr-reference/stop", {"session_id": session_id})
                except ControlError:
                    pass  # Pending/error report remains rejected, not a cleanup success.
            raise ControlError(f"reference {state} operation still pending for session {session_id}")
        sleep(min(0.25, deadline - monotonic()))
        try:
            value = client.request("GET", "/v1/sr-reference/status")
        except TransportError:
            value = None  # Keep waiting for THIS operation; never submit a replacement.


def start_reference(client: Client, scenario: str, *, gl_diagnostics: bool = False, monotonic=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    session_id = "reference-" + uuid.uuid4().hex
    try:
        try:
            request = {"scenario": scenario, "session_id": session_id}
            if gl_diagnostics: request["gl_diagnostics"] = True
            started = client.request("POST", "/v1/sr-reference/sessions", request)
        except TransportError:
            started = None
        return wait_reference_state(client, session_id, "running", started, monotonic=monotonic, sleep=sleep)
    except (KeyboardInterrupt, SystemExit):
        try:
            client.request("POST", "/v1/sr-reference/stop", {"session_id": session_id})
        except ControlError:
            pass
        raise


def stop_reference(client: Client, session_id: str, *, monotonic=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    try:
        stopped = client.request("POST", "/v1/sr-reference/stop", {"session_id": session_id})
    except TransportError:
        stopped = None
    return wait_reference_state(client, session_id, "stopped", stopped, monotonic=monotonic, sleep=sleep)


def observe_reference(client: Client, scenario: str, seconds: float, *, max_stop_lateness: float = 0.1, gl_diagnostics: bool = False,
                      monotonic=time.monotonic, sleep=time.sleep) -> dict[str, Any]:
    """Start and freeze in one process, including cleanup on interruption.

    The monotonic window starts at the successful START response. Transport and
    device freeze latency are not a hard real-time guarantee; report lateness.
    No trace retrieval or replay admission is performed here.
    """
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 0 < seconds <= 60:
        raise ControlError("observation seconds must be finite and in (0, 60]")
    if (isinstance(max_stop_lateness, bool) or not isinstance(max_stop_lateness, (int, float)) or
            not math.isfinite(max_stop_lateness) or not 0 <= max_stop_lateness <= 1):
        raise ControlError("maximum stop lateness must be finite and in [0, 1]")
    caps = client.request("GET", "/v1/sr-reference/capabilities")
    if (caps.get("accessibility_ready") is not True or caps.get("post_payload_collection") is not True or
            caps.get("async_session_control") is not True or caps.get("stop_preserves_capture_and_exits_game") is not True or
            caps.get("game_exit_verification") != "authenticated_pid_absence"):
        raise ControlError("accessible worker with asynchronous capture/retention and verified game-process exit required")
    if gl_diagnostics and caps.get("gl_diagnostic_collection") is not True:
        raise ControlError("worker GL diagnostic retention required")
    session = start_reference(client, scenario, gl_diagnostics=gl_diagnostics, monotonic=monotonic, sleep=sleep)
    if not isinstance(session, dict) or not isinstance(session.get("session_id"), str) or not session["session_id"]:
        raise ControlError("START response lacks a session identity; check worker status")
    session_id = session["session_id"]
    start = monotonic()
    deadline = start + seconds
    try:
        trace = session.get("trace") or {}
        if (session.get("state") != "running" or session.get("scenario") != scenario or
                session.get("accessibility_ready") is not True or not trace or
                trace.get("paused") or trace.get("full") or trace.get("capture_errors")):
            raise ControlError("START capture gate failed: " + compact_status(session))
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0:
                break
            sleep(min(remaining, 1.0))
    finally:
        dispatched = monotonic()
        stopped = stop_reference(client, session_id, monotonic=monotonic, sleep=sleep)
    finished = stopped.get("session") if "session" in stopped else stopped
    if not isinstance(finished, dict) or finished.get("session_id") != session_id:
        raise ControlError("STOP response does not match the started session")
    trace = finished.get("trace") or {}
    lateness = max(0.0, dispatched - deadline)
    window_valid = lateness <= max_stop_lateness
    capture_valid = (finished.get("state") == "stopped" and finished.get("scenario") == scenario and
             trace.get("paused") is True and trace.get("full") is False and
             type(trace.get("bytes")) is int and 64 <= trace["bytes"] <= 512 * 1024 * 1024 and
             type(trace.get("capture_errors")) is int and trace["capture_errors"] == 0 and
             finished.get("game_process_ended") is True)
    gl = finished.get("gl_diagnostics") or {}
    if gl_diagnostics:
        capture_valid = capture_valid and gl.get("enabled") is True and gl.get("complete") is True and gl.get("capture_errors") == 0
    return {
        "gl_diagnostics": gl if gl_diagnostics else None,
        "schema": "armport_sr_reference_observation_v1",
        "decision": "PASS" if window_valid and capture_valid else "STOP",
        "gate": "reference_capture_finalization" if window_valid else "reference_observation_window",
        "session_id": session_id, "scenario": scenario,
        "state": finished.get("state"),
        "game_process_ended": finished.get("game_process_ended"),
        "observation_seconds": seconds,
        "host_observation_seconds": round(dispatched - start, 6),
        "max_stop_lateness_seconds": max_stop_lateness,
        "stop_request_lateness_seconds": round(lateness, 6),
        "stop_transport_seconds": round(monotonic() - dispatched, 6),
        "trace": {key: trace.get(key) for key in ("bytes", "paused", "full", "capture_errors")},
        "replay_admission": "NOT_RUN",
    }


def pull_trace(client: Client, session_id: str, output: Path, *, payloads: bool = False, gl_diagnostics: bool = False) -> int:
    if payloads and gl_diagnostics:
        raise ControlError("choose exactly one retained stream")
    status = client.request("GET", "/v1/sr-reference/status")
    session = status.get("session") if "session" in status else status
    if not isinstance(session, dict) or session.get("session_id") != session_id:
        raise ControlError("requested session is not retained")
    trace = session.get("trace")
    if session.get("state") != "stopped" or not isinstance(trace, dict) or not trace.get("paused"):
        raise ControlError("session must be stopped before trace retrieval")
    if trace.get("full") or trace.get("capture_errors"):
        raise ControlError("capture is full or reports errors; reusable retrieval rejected")
    expected = int(trace.get("bytes", -1))
    if gl_diagnostics:
        gl = session.get("gl_diagnostics") or {}
        if gl.get("enabled") is not True or gl.get("complete") is not True or gl.get("capture_errors") != 0:
            raise ControlError("GL diagnostic capture is absent or incomplete")
        expected = gl.get("bytes", -1)
        if type(expected) is not int or not 48 <= expected <= 64 * 1024 * 1024:
            raise ControlError("GL diagnostic size is invalid")
    if not (48 if gl_diagnostics else 64) <= expected <= 512 * 1024 * 1024:
        raise ControlError("trace size is unavailable")
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise ControlError("fresh capture output required")
    partial = output.with_name(output.name + ".partial")
    written = 0
    try:
        with partial.open("xb") as stream:
            first = True
            while written < expected:
                length = min(MAX_CHUNK, expected - written)
                request = {
                    "length": length,
                    "offset": written,
                    "session_id": session_id,
                }
                if payloads or gl_diagnostics:
                    request["stream"] = "gl" if gl_diagnostics else "payloads"
                response = client.request("POST", "/v1/sr-reference/trace", request)
                if payloads or gl_diagnostics:
                    total = response.get("total_bytes")
                    if (type(total) is not int or not (48 if gl_diagnostics else 72) <= total <= 64 * 1024 * 1024 or
                            response.get("complete") is not True or response.get("capture_errors") != 0 or
                            ((gl_diagnostics or not first) and total != expected)):
                        raise ControlError("payload capture is incomplete, changed, oversized, or failed")
                    expected = total
                first = False
                data = bytes.fromhex(str(response.get("data_hex", "")))
                if (len(data) != int(response.get("length", -1)) or not data or len(data) > length or
                        written + len(data) > expected or response.get("offset") != written or
                        response.get("session_id") != session_id):
                    raise ControlError("trace transfer made no progress")
                stream.write(data)
                written += len(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(partial, output)  # Exclusive publication; never overwrite accepted bytes.
        partial.unlink()
    except Exception:
        # Preserve rejected/partial capture bytes for diagnosis and recovery.
        raise
    return written


def diagnose_rejected_trace(client: Client, session_id: str, output: Path, plan_path: Path) -> str:
    """Preserve stopped failed bytes separately; never publish reusable evidence."""
    from collections import Counter
    from armport.sr_trace import iter_trace, load_trace_plan
    if not output.name.endswith(".rejected.trace"):
        raise ControlError("diagnostic output must end in .rejected.trace")
    plan = load_trace_plan(plan_path)
    value = client.request("GET", "/v1/sr-reference/status")
    session = value.get("session") if "session" in value else value
    if not isinstance(session, dict) or session.get("session_id") != session_id:
        raise ControlError("requested session is not retained")
    trace = session.get("trace") or {}
    if (session.get("state") != "stopped" or not trace.get("paused") or
            not (trace.get("full") or trace.get("capture_errors"))):
        raise ControlError("diagnostics require a stopped rejected capture")
    expected = trace.get("bytes")
    if type(expected) is not int or not 64 <= expected <= 512 * 1024 * 1024:
        raise ControlError("trace size is unavailable")
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("xb") as stream:
        written = 0
        while written < expected:
            length = min(MAX_CHUNK, expected - written)
            response = client.request("POST", "/v1/sr-reference/trace", {
                "length": length, "offset": written, "session_id": session_id})
            data = bytes.fromhex(str(response.get("data_hex", "")))
            if (not data or len(data) > length or response.get("length") != len(data) or
                    response.get("offset") != written or response.get("session_id") != session_id):
                raise ControlError("diagnostic transfer made no progress; rejected prefix retained")
            stream.write(data)
            written += len(data)
        stream.flush()
        os.fsync(stream.fileno())
    codes = {0x5041594c: "PAYLOAD_APPEND_FAILED", 0x54524345: "CAPTURE_STOPPED_FULL"}
    reasons = Counter()
    calls = 0
    post_bytes = 0
    last_call = "none"
    first_error_seconds = None
    for record in iter_trace(output, plan):
        if record["kind"] == "call":
            calls += 1
            last_call = record["name"]
            post_bytes += sum(b["length"] for b in record["buffers"] if b["phase"] == "post")
            if record["flags"]: reasons["BUFFER_OBSERVATION_FAILED"] += 1
        elif record["name"] == "capture.error":
            if first_error_seconds is None:
                first_error_seconds = (record["timestamp_ns"] - record["trace_start_ns"]) / 1e9
            reasons[codes.get(record["result"][0], "OTHER_CAPTURE_ERROR")] += 1
    labels = ",".join(f"{name}:{count}" for name, count in sorted(reasons.items())) or "none"
    timing = "" if first_error_seconds is None else f" first_error_seconds={first_error_seconds:.3f}"
    return (f"sr-reference-diagnostic=REJECTED bytes={written} calls={calls} "
            f"declared_post_bytes={post_bytes} last_call={last_call} reasons={labels}{timing} reusable=0")


def pull_rejected_gl(client: Client, session_id: str, output: Path) -> int:
    """Retain frozen rejected GL bytes; never route them into success retrieval."""
    if not output.name.endswith('.rejected.gl'):
        raise ControlError('diagnostic output must end in .rejected.gl')
    value = client.request('GET', '/v1/sr-reference/status')
    session = value.get('session') if 'session' in value else value
    if not isinstance(session, dict) or session.get('session_id') != session_id:
        raise ControlError('requested session is not retained')
    trace = session.get('trace') or {}
    gl = session.get('gl_diagnostics') or {}
    if (session.get('state') != 'stopped' or trace.get('paused') is not True or gl.get('enabled') is not True or
            gl.get('complete') not in (True, False) or type(gl.get('capture_errors')) is not int or gl['capture_errors'] < 0 or
            not (trace.get('capture_errors') or trace.get('full') or gl['capture_errors'] or not gl['complete'])):
        raise ControlError('diagnostics require a stopped rejected GL capture')
    expected = gl.get('bytes')
    if type(expected) is not int or not 48 <= expected <= 64 * 1024 * 1024:
        raise ControlError('rejected GL size is invalid')
    output.parent.mkdir(parents=True, exist_ok=True)
    partial = output.with_name(output.name + '.partial')
    written = 0
    with partial.open('xb') as stream:
        while written < expected:
            length = min(MAX_CHUNK, expected - written)
            response = client.request('POST', '/v1/sr-reference/trace',
                                     dict(stream='gl', session_id=session_id, offset=written, length=length))
            data = bytes.fromhex(str(response.get('data_hex', '')))
            if (response.get('session_id') != session_id or response.get('offset') != written or
                    response.get('length') != len(data) or not 0 < len(data) <= length or
                    response.get('total_bytes') != expected or response.get('complete') is not gl['complete'] or
                    response.get('capture_errors') != gl['capture_errors']):
                raise ControlError('rejected GL transfer contract changed; prefix preserved')
            stream.write(data)
            written += len(data)
        stream.flush()
        os.fsync(stream.fileno())
    os.link(partial, output)
    partial.unlink()
    return written


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    result.add_argument("--auth-token-env", default="ARMPORT_TOKEN")
    commands = result.add_subparsers(dest="command", required=True)
    commands.add_parser("capabilities")
    commands.add_parser("status")
    start = commands.add_parser("start")
    start.add_argument("--scenario", required=True)
    start.add_argument("--gl-diagnostics", action="store_true")
    observe = commands.add_parser("observe", help="start, observe, and always stop without model round trips")
    observe.add_argument("--scenario", required=True)
    observe.add_argument("--gl-diagnostics", action="store_true")
    observe.add_argument("--seconds", type=float, required=True)
    observe.add_argument("--max-stop-lateness", type=float, default=0.1,
                         help="allowed host stop-dispatch lateness, seconds (default: 0.1)")
    observe.add_argument("--report", type=Path, required=True, help="exclusive fresh observation report")
    replay = commands.add_parser("replay")
    replay.add_argument("--session", required=True)
    replay.add_argument("--actions", type=Path, required=True)
    wait = commands.add_parser("wait")
    wait.add_argument("--session", required=True)
    wait.add_argument("--timeout-seconds", type=int, default=600)
    stop = commands.add_parser("stop")
    stop.add_argument("--session", required=True)
    pull = commands.add_parser("pull")
    pull.add_argument("--session", required=True)
    pull.add_argument("--output", type=Path, required=True)
    pull.add_argument("--payloads", action="store_true", help="retrieve finalized native post-call bytes")
    pull.add_argument("--gl-diagnostics", action="store_true", help="retrieve separate original GL diagnostic bytes")
    diagnose = commands.add_parser("diagnose", help="preserve and summarize rejected trace bytes only")
    diagnose.add_argument("--session", required=True)
    diagnose.add_argument("--output", type=Path, required=True)
    diagnose.add_argument("--plan", type=Path, required=True)
    diagnose_gl = commands.add_parser('diagnose-gl', help='retain rejected GL bytes without success admission')
    diagnose_gl.add_argument('--session', required=True)
    diagnose_gl.add_argument('--output', type=Path, required=True)
    return result


def main() -> int:
    args = parser().parse_args()
    token = os.environ.get(args.auth_token_env, "")
    if not token:
        raise ControlError(f"{args.auth_token_env} is not set")
    client = Client(args.endpoint, token)
    if args.command == "capabilities":
        value = client.request("GET", "/v1/sr-reference/capabilities")
        print(
            f"sr-reference-api=READY accessibility_ready={int(bool(value.get('accessibility_ready')))} "
            f"max_actions={value.get('max_actions')} max_trace_chunk_bytes={value.get('max_trace_chunk_bytes')} "
            f"post_payload_collection={int(value.get('post_payload_collection') is True)} "
            f"async_session_control={int(value.get('async_session_control') is True)} "
            f"stop_exits_game={int(value.get('stop_preserves_capture_and_exits_game') is True)} "
            f"exit_verification={value.get('game_exit_verification', 'UNVERIFIED')} "
            f"{compact_installation(value.get('reference_installation') or {})}"
        )
    elif args.command == "status":
        print(compact_status(client.request("GET", "/v1/sr-reference/status")))
    elif args.command == "start":
        print(compact_status(start_reference(client, args.scenario, gl_diagnostics=args.gl_diagnostics)))
    elif args.command == 'diagnose-gl':
        print('sr-reference-gl-diagnostic=REJECTED bytes=%d reusable=0' % pull_rejected_gl(client, args.session, args.output))
    elif args.command == "observe":
        # Reserve the report before launching; existing evidence is never overwritten.
        with args.report.open("x", encoding="utf-8") as stream:
            try:
                result = observe_reference(client, args.scenario, args.seconds, max_stop_lateness=args.max_stop_lateness, gl_diagnostics=args.gl_diagnostics)
            except BaseException as error:
                json.dump({"decision": "STOP", "gate": "reference_control", "reason": str(error)[:600],
                           "replay_admission": "NOT_RUN"}, stream, sort_keys=True, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
                raise
            json.dump(result, stream, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        trace = result["trace"]
        print(f"sr-reference-observe={result['decision']} session={result['session_id']} "
              f"seconds={result['host_observation_seconds']} stop_lateness={result['stop_request_lateness_seconds']} "
              f"trace_bytes={trace['bytes']} full={int(bool(trace['full']))} "
              f"capture_errors={trace['capture_errors']} replay_admission=NOT_RUN")
        return 0 if result["decision"] == "PASS" else 1
    elif args.command == "replay":
        print(compact_status(client.request("POST", "/v1/sr-reference/replay", {
            "actions": load_actions(args.actions), "session_id": args.session,
        })))
    elif args.command == "wait":
        deadline = time.monotonic() + args.timeout_seconds
        while True:
            value = client.request("GET", "/v1/sr-reference/status")
            session = value.get("session") if "session" in value else value
            if not isinstance(session, dict) or session.get("session_id") != args.session:
                raise ControlError("requested session is not retained")
            if session.get("state") != "replaying":
                print(compact_status(value))
                if session.get("state") == "failed":
                    return 1
                break
            if time.monotonic() >= deadline:
                raise ControlError("replay wait timed out")
            time.sleep(1.0)
    elif args.command == "stop":
        print(compact_status(stop_reference(client, args.session)))
    elif args.command == "pull":
        count = pull_trace(client, args.session, args.output, payloads=args.payloads, gl_diagnostics=args.gl_diagnostics)
        print(f"sr-reference-{'payloads' if args.payloads else 'trace'}=PASS bytes={count} output={args.output}")
    elif args.command == "diagnose":
        print(diagnose_rejected_trace(client, args.session, args.output, args.plan))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (ControlError, ValueError, OSError, json.JSONDecodeError) as error:
        print(f"sr-reference-control=FAIL reason={error}", file=sys.stderr)
        raise SystemExit(1)
