"""Binary layout shared by the function verifier, its preparer and the native harness."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

from .errors import InputError
from .sr_target_exec import SR_OBSERVATION_BYTES

SR_FUNCTION_ABI_VERSION: Final = 1
SR_FUNCTION_INPUT_MAGIC: Final = 0x3146_5253  # SRF1
SR_FUNCTION_OUTPUT_MAGIC: Final = 0x3152_4653  # SFR1
SR_FUNCTION_INPUT_HEADER_BYTES: Final = 128
SR_FUNCTION_OUTPUT_HEADER_BYTES: Final = 96
SR_FUNCTION_PAGE_BYTES: Final = 16
SR_FUNCTION_INTERCEPT_BYTES: Final = 16
SR_FUNCTION_RESULT_BYTES: Final = 400
SR_FUNCTION_EVENT_BYTES: Final = 120
SR_FUNCTION_MEMORY_CHANGE_BYTES: Final = 8
SR_FUNCTION_GENERATED_CONTENT: Final = 0xFFFF_FFFF
SR_FUNCTION_GUARD_CONTENT: Final = 0xFFFF_FFFE

SR_FUNCTION_PAGE_READ: Final = 1
SR_FUNCTION_PAGE_WRITE: Final = 2
SR_FUNCTION_PAGE_EXECUTE: Final = 4

# Entry argument adapter: original A32 code `mov r0, r1; ldr pc, [pc, #-4];
# .word entry`. Bounded fixtures put an object pointer in r0; a function sized
# by an entry r0 count instead receives the bounded scalar r1. The source
# executes this page; the local target applies the identical copy natively
# (function_target.c). Lies above the heap and below the control landings.
SR_FUNCTION_ENTRY_ADAPTER_ADDRESS: Final = 0x2BFF_E000
SR_FUNCTION_ENTRY_ADAPTER_WORDS: Final = (0xE1A0_0001, 0xE51F_F004)


def entry_adapter_page(function_entry: int) -> "SrFunctionPage":
    code = struct.pack("<3I", *SR_FUNCTION_ENTRY_ADAPTER_WORDS, function_entry)
    return SrFunctionPage(SR_FUNCTION_ENTRY_ADAPTER_ADDRESS, code + bytes(4096 - len(code)),
                          permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE)


SR_FUNCTION_INTERCEPT_FUNCTION: Final = 1
SR_FUNCTION_INTERCEPT_IMPORT: Final = 2
SR_FUNCTION_INTERCEPT_SVC: Final = 3
SR_FUNCTION_INTERCEPT_SENTINEL: Final = 4
SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN: Final = 5
SR_FUNCTION_INTERCEPT_IMPORT_NORETURN: Final = 6

SR_FUNCTION_EVENT_KINDS: Final = {
    1: "call",
    2: "tail_call",
    3: "import",
    4: "svc",
    5: "return",
}

SR_FUNCTION_OK: Final = 0
SR_FUNCTION_INPUT_INVALID: Final = 1
SR_FUNCTION_ADDRESS_BUSY: Final = 2
SR_FUNCTION_MAPPING_FAILED: Final = 3
SR_FUNCTION_SIGNAL_SETUP_FAILED: Final = 4
SR_FUNCTION_OUTPUT_LIMIT: Final = 5
SR_FUNCTION_EVENT_LIMIT: Final = 6
SR_FUNCTION_INTERNAL_ERROR: Final = 7
SR_FUNCTION_COVERAGE_CPU_BUDGET: Final = 8
SR_FUNCTION_COVERAGE_STACK_BUDGET: Final = 9
SR_FUNCTION_COVERAGE_BLOCK_BUDGET: Final = 10

_INPUT_HEADER = struct.Struct("<16I2Q12I")
_OUTPUT_HEADER = struct.Struct("<16IQ6I")
_PAGE = struct.Struct("<4I")
_INTERCEPT = struct.Struct("<4I")
_RESULT_PREFIX = struct.Struct("<Q4I")
_EVENT = struct.Struct("<Q10I64s2I")
_CHANGE = struct.Struct("<IB3x")
_OBSERVATION = struct.Struct("<16I4I256s10I")


if (
    _INPUT_HEADER.size != SR_FUNCTION_INPUT_HEADER_BYTES
    or _OUTPUT_HEADER.size != SR_FUNCTION_OUTPUT_HEADER_BYTES
    or _PAGE.size != SR_FUNCTION_PAGE_BYTES
    or _INTERCEPT.size != SR_FUNCTION_INTERCEPT_BYTES
    or _RESULT_PREFIX.size + SR_OBSERVATION_BYTES != SR_FUNCTION_RESULT_BYTES
    or _EVENT.size != SR_FUNCTION_EVENT_BYTES
    or _CHANGE.size != SR_FUNCTION_MEMORY_CHANGE_BYTES
    or _OBSERVATION.size != SR_OBSERVATION_BYTES
):
    raise RuntimeError("SR-B3 function ABI size mismatch")


@dataclass(frozen=True, slots=True)
class SrFunctionPage:
    guest_address: int
    contents: bytes | None
    size: int | None = None
    permissions: int = SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_WRITE
    guard: bool = False

    def __post_init__(self) -> None:
        size = len(self.contents) if self.contents is not None else self.size
        if (
            size is None
            or size <= 0
            or self.guest_address % 4096
            or size % 4096
            or self.guest_address > 0x1_0000_0000 - size
        ):
            raise InputError("SR_FUNCTION_PAGE: mapping is invalid")
        if self.guard:
            if self.contents is not None or self.permissions != 0:
                raise InputError("SR_FUNCTION_PAGE: guard must be inaccessible and content-free")
            if self.guest_address < 0x0001_0000:
                raise InputError("SR_FUNCTION_PAGE: guard is below the reservable guest range")
            return
        if self.permissions not in range(1, 8):
            raise InputError("SR_FUNCTION_PAGE: mapping permissions are invalid")
        end = self.guest_address + size
        in_low = 0x0001_0000 <= self.guest_address and end <= 0x0100_0000
        in_high = 0x1000_0000 <= self.guest_address and end <= 0x2C00_0000
        if not (in_low or in_high):
            raise InputError("SR_FUNCTION_PAGE: mapping is outside reproducible ranges")
        if self.contents is not None and self.size not in {None, len(self.contents)}:
            raise InputError("SR_FUNCTION_PAGE: content size differs")

    @property
    def byte_count(self) -> int:
        return len(self.contents) if self.contents is not None else int(self.size)


@dataclass(frozen=True, slots=True)
class SrFunctionIntercept:
    guest_address: int
    isa: int
    intercept_kind: int
    target: int

    def __post_init__(self) -> None:
        if self.isa not in {1, 2}:
            raise InputError("SR_FUNCTION_INTERCEPT: ISA is invalid")
        if self.intercept_kind not in {
            SR_FUNCTION_INTERCEPT_FUNCTION,
            SR_FUNCTION_INTERCEPT_IMPORT,
            SR_FUNCTION_INTERCEPT_SVC,
            SR_FUNCTION_INTERCEPT_SENTINEL,
            SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN,
            SR_FUNCTION_INTERCEPT_IMPORT_NORETURN,
        }:
            raise InputError("SR_FUNCTION_INTERCEPT: kind is invalid")
        alignment = 4 if self.isa == 1 else 2
        if (
            not 0 <= self.guest_address <= 0xFFFF_FFFF
            or (self.guest_address & ~1) % alignment
            or not 0 <= self.target <= 0xFFFF_FFFF
        ):
            raise InputError("SR_FUNCTION_INTERCEPT: address or target is invalid")
