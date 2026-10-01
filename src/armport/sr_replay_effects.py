"""Real API semantics supplied explicitly to the shared replay families.

No game names, PCs, inferred prototypes, or catch-all successful no-ops. Memory
providers independently check the transformation before the common batch commit.
Write providers use a caller-supplied sandbox sink, not a fabricated descriptor.
These are controller providers; matching native memory providers live alongside
the native adapter ABI. Native file/GL/object implementations remain explicit.
"""
from __future__ import annotations

import os
import stat
from types import MappingProxyType
from typing import Callable, Mapping

from .sr_replay_adapters import EffectCall, ReplayContract, ReplayEffect
from .sr_trace import TraceError


def memory_effect(operation: str) -> ReplayEffect:
    if operation not in {"memcpy", "memmove", "memset"}:
        raise TraceError("SR_E2_API_EFFECT: unsupported memory operation")

    def apply(call: EffectCall) -> None:
        if len(call.arguments) != 3 or any(len(a) != 1 for a in call.arguments):
            raise TraceError("SR_E2_API_EFFECT: memory AAPCS signature differs")
        destination, source, count = (a[0] for a in call.arguments)
        if count > 64 * 1024 * 1024 or call.result != (destination, 0):
            raise TraceError("SR_E2_API_EFFECT: memory result/extent differs")
        if operation == "memset":
            if call.inputs:
                raise TraceError("SR_E2_API_EFFECT: unexpected memset input capture")
            data = bytes([source & 255]) * count
        else:
            if len(call.inputs) != 1 or call.inputs[0][0] != 1 or len(call.inputs[0][1]) != count:
                raise TraceError("SR_E2_API_EFFECT: incomplete copy source")
            if count and operation == "memcpy" and destination < source + count and source < destination + count:
                raise TraceError("SR_E2_API_EFFECT: memcpy overlap is undefined")
            data = call.inputs[0][1]  # Snapshot gives memmove its overlap semantics.
        if call.outputs != ((destination, data),):
            raise TraceError("SR_E2_API_EFFECT: captured bytes disagree with API transformation")

    return ReplayEffect(f"libc-{operation}-guest-bytes-v1", apply)


def memory_contract(operation: str, parameters: tuple[str, ...], returned: str) -> ReplayContract:
    """Validate a supplied signature; the symbol can be any caller-chosen name."""
    if (operation not in {"memcpy", "memmove", "memset"} or len(parameters) != 3 or
            not parameters[0].startswith(("gptr(out,", "gptr(inout,")) or
            parameters[2] not in {"int32", "uint32"} or not returned.startswith("gptr(") or
            (operation == "memset" and parameters[1] not in {"int32", "uint32"}) or
            (operation != "memset" and not parameters[1].startswith("gptr(in,"))):
        raise TraceError("SR_E2_API_EFFECT: unsupported memory API signature")
    return ReplayContract(parameters, returned, "effect", effect=operation, return_argument=0,
                          write_only_arguments=(0,) if parameters[0].startswith("gptr(inout,") else ())


def write_effect(sink: Callable[[int, bytes], int]) -> ReplayEffect:
    """Use an explicit deterministic sink and require its actual short-write result.

    Failed calls have no proven external effect and are rejected. No host fd from
    the reference is reused. The caller provides its sandbox descriptor mapping.
    A sink mismatch is terminal at ReplaySession, even if the sink wrote bytes.
    """
    if not callable(sink):
        raise TraceError("SR_E2_API_EFFECT: write sink missing")

    def apply(call: EffectCall) -> None:
        if (len(call.arguments) != 3 or any(len(a) != 1 for a in call.arguments) or call.outputs or
                len(call.inputs) != 1 or call.inputs[0][0] != 1 or call.result[1]):
            raise TraceError("SR_E2_API_EFFECT: write contract differs")
        descriptor, _, count = (a[0] for a in call.arguments)
        data = call.inputs[0][1]
        result = call.result[0]
        if len(data) != count or result & 0x80000000 or result > count:
            raise TraceError("SR_E2_API_EFFECT: failed/invalid write requires an error-aware provider")
        actual = sink(descriptor, data)
        if type(actual) is not int or actual != result:
            raise TraceError("SR_E2_API_EFFECT: actual sink result differs")

    return ReplayEffect("posix-write-explicit-sink-v1", apply)


def strncpy_effect() -> ReplayEffect:
    """Validate truncation and padding from bounded, verified source bytes.

    The common adapter checks the NUL just beyond a short capture. It never
    reads past the requested count when the source capture fills that count.
    No host pointer, target name, or destination string length is inferred.
    """
    def apply(call: EffectCall) -> None:
        if (len(call.arguments) != 3 or any(len(a) != 1 for a in call.arguments) or
                len(call.inputs) != 1 or call.inputs[0][0] != 1):
            raise TraceError("SR_E2_API_EFFECT: strncpy signature/source differs")
        destination, source, count = (a[0] for a in call.arguments)
        data = call.inputs[0][1]
        if (count > 64 * 1024 * 1024 or len(data) > count or b"\0" in data or
                call.result != (destination, 0) or (count and (not destination or not source))):
            raise TraceError("SR_E2_API_EFFECT: strncpy result/extent differs")
        read_length = len(data) + (len(data) < count)
        if count and destination < source + read_length and source < destination + count:
            raise TraceError("SR_E2_API_EFFECT: strncpy overlap is undefined")
        if call.outputs != ((destination, data + bytes(count - len(data))),):
            raise TraceError("SR_E2_API_EFFECT: strncpy padding/truncation differs")

    return ReplayEffect("libc-strncpy-bounded-bytes-v1", apply)


def strncpy_contract(parameters: tuple[str, ...], returned: str) -> ReplayContract:
    if (len(parameters) != 3 or not parameters[0].startswith(("gptr(out,", "gptr(inout,")) or
            not parameters[1].startswith("gptr(in,") or parameters[2] not in {"int32", "uint32"} or
            not returned.startswith("gptr(")):
        raise TraceError("SR_E2_API_EFFECT: unsupported strncpy API signature")
    return ReplayContract(parameters, returned, "effect", effect="strncpy", return_argument=0,
                          write_only_arguments=(0,) if parameters[0].startswith("gptr(inout,") else ())


def memchr_effect() -> ReplayEffect:
    def apply(call: EffectCall) -> None:
        if (len(call.arguments) != 3 or any(len(a) != 1 for a in call.arguments) or
                call.outputs or len(call.inputs) != 1 or call.inputs[0][0] != 0):
            raise TraceError("SR_E2_API_EFFECT: memchr signature/input differs")
        source, value, count = (a[0] for a in call.arguments)
        data = call.inputs[0][1]
        if count > 64 * 1024 * 1024 or len(data) != count or (count and not source):
            raise TraceError("SR_E2_API_EFFECT: memchr source extent differs")
        offset = data.find(bytes([value & 255]))
        expected = 0 if offset < 0 else source + offset
        if expected > 0xffffffff or call.result != (expected, 0):
            raise TraceError("SR_E2_API_EFFECT: memchr first-match result differs")
    return ReplayEffect("libc-memchr-buffer-offset-v1", apply)


def memchr_contract(parameters: tuple[str, ...], returned: str) -> ReplayContract:
    if (len(parameters) != 3 or not parameters[0].startswith("gptr(in,") or
            parameters[1] not in {"int32", "uint32"} or parameters[2] not in {"int32", "uint32"} or
            not returned.startswith("gptr(")):
        raise TraceError("SR_E2_API_EFFECT: unsupported memchr API signature")
    return ReplayContract(parameters, returned, "effect", effect="memchr", return_buffer_argument=0)


def file_write_effect(descriptors: Mapping[int, int]) -> ReplayEffect:
    """Execute write against explicitly bound, caller-owned regular files.

    Neither reference fd numbers nor unbound guest descriptors become host fds.
    The controller owns descriptor lifetime/isolation through session finish.
    Pipes/sockets/devices are not admitted here: a blocking provider would hold
    the serialized replay cursor. Errors are checked against actual OS errno,
    not suppressed. An effect mismatch cannot undo an already performed write.
    """
    bindings = MappingProxyType(dict(descriptors))
    for guest, host in bindings.items():
        if type(guest) is not int or not 0 <= guest <= 0x7fffffff or type(host) is not int or host < 0:
            raise TraceError("SR_E2_API_EFFECT: invalid file descriptor binding")
        try:
            if not stat.S_ISREG(os.fstat(host).st_mode):
                raise TraceError("SR_E2_API_EFFECT: write provider requires a regular sandbox file")
        except OSError as exc:
            raise TraceError("SR_E2_API_EFFECT: file descriptor is not open") from exc

    def apply(call: EffectCall) -> None:
        if (len(call.arguments) != 3 or any(len(a) != 1 for a in call.arguments) or call.outputs or
                len(call.inputs) != 1 or call.inputs[0][0] != 1 or call.result[1]):
            raise TraceError("SR_E2_API_EFFECT: file write contract differs")
        descriptor, pointer, count = (a[0] for a in call.arguments)
        data = call.inputs[0][1]
        if (descriptor not in bindings or count > 64 * 1024 * 1024 or len(data) != count or
                (count and not pointer) or
                (call.result[0] != 0xffffffff and call.result[0] > count)):
            raise TraceError("SR_E2_API_EFFECT: unbound descriptor or invalid write extent/result")
        host = bindings[descriptor]
        try:
            if not stat.S_ISREG(os.fstat(host).st_mode):
                raise TraceError("SR_E2_API_EFFECT: sandbox descriptor changed type")
        except OSError as exc:
            raise TraceError("SR_E2_API_EFFECT: sandbox descriptor lifetime ended") from exc
        try:
            actual = os.write(host, data)
        except OSError as exc:
            if call.result[0] != 0xffffffff or call.errno != exc.errno:
                raise TraceError("SR_E2_API_EFFECT: actual write failure differs") from exc
        else:
            if actual != call.result[0]:
                raise TraceError("SR_E2_API_EFFECT: actual file write result differs")

    return ReplayEffect("posix-write-bound-regular-file-v1", apply)
