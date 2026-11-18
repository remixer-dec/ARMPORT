"""Shared native vector-generator binding for SR qualification."""

from __future__ import annotations

import ctypes
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import InputError, ToolchainError
from .sr_device_oracle import (
    SR_MEMORY_PROFILE_INDEX_AXIS, SR_VECTOR_ISA_A32, SR_VECTOR_ISA_T16, SR_VECTOR_ISA_T32,
    valid_index_axis,
)
from .sr_target_exec import SR_STATE_BYTES, SrExecutionState, _NativeState


SR_VECTOR_GENERATOR_VERSION = 7
SR_FUNCTION_VECTOR_GENERATOR_VERSION = 2
# The existing bounded native profiles rotate these scalar edges through r1-r3.
# This describes their current ABI; it does not alter generated input bytes.
SR_FUNCTION_BOUNDED_SCALAR_EDGES = (0, 1, 2, 7, 8, 15, 16, 31, 32, 63, 127, 255)
SR_CONTROL_LANDING_BASE = 0x2BFF_F000
SR_CONTROL_LANDING_SLOTS = 16
SR_CONTROL_INDEX_VALUES = 8
SR_CONTROL_PROFILE_REGISTER_TARGET = 4
SR_CONTROL_PROFILE_TABLE_INDEX = 5
SR_CONTROL_PROFILE_SUM_TARGET = 6
SR_CONTROL_ISA_POLICIES = {"arm": 0, "thumb": 1, "mixed": 2}
SR_FUNCTION_EVENT_KINDS = {
    "call": 1,
    "tail_call": 2,
    "import": 3,
    "svc": 4,
    "return": 5,
}


def function_scalar_edge_indices(input_profile: str) -> tuple[int, ...]:
    """Explore zero in each scalar argument before the remaining native edges."""
    if input_profile not in ('bounded-object-v1', 'bounded-arguments-v1'):
        return ()
    period = len(SR_FUNCTION_BOUNDED_SCALAR_EDGES)
    return tuple(dict.fromkeys((0, period - 1, period - 2, *range(period))))


@dataclass(frozen=True, slots=True)
class SrFunctionVectorProfile:
    function_entry: int
    stack_low: int
    stack_high: int
    heap_low: int
    heap_high: int
    return_sentinel: int

    def __post_init__(self) -> None:
        values = (
            self.function_entry, self.stack_low, self.stack_high,
            self.heap_low, self.heap_high, self.return_sentinel,
        )
        if any(not 0 <= value <= 0xFFFF_FFFF for value in values):
            raise InputError("SR_FUNCTION_VECTOR_PROFILE: address does not fit uint32")
        if (
            self.stack_low >= self.stack_high
            or self.heap_low >= self.heap_high
            or self.stack_high - self.stack_low < 256
            or self.heap_high - self.heap_low < 256
            or self.stack_low % 16
            or self.stack_high % 16
            or not self.return_sentinel
        ):
            raise InputError("SR_FUNCTION_VECTOR_PROFILE: mapped ranges are invalid")


@dataclass(frozen=True, slots=True)
class SrMemoryVectorProfile:
    base_register: int | None
    index_register: int | None = None
    index_value: int = 0
    base_index_alias: bool = False
    minimum_alignment: int = 1
    indexed_axis: bool = False

    def __post_init__(self) -> None:
        if self.base_register is not None and not 0 <= self.base_register < 15:
            raise InputError("SR_MEMORY_VECTOR_PROFILE: base register is invalid")
        if self.index_register is not None and not 0 <= self.index_register < 15:
            raise InputError("SR_MEMORY_VECTOR_PROFILE: index register is invalid")
        if not 0 <= self.index_value <= 0xFFFF:
            raise InputError("SR_MEMORY_VECTOR_PROFILE: index value is invalid")
        if self.minimum_alignment not in {1, 2, 4, 8, 16}:
            raise InputError("SR_MEMORY_VECTOR_PROFILE: alignment is invalid")
        if self.base_register is None and self.index_register is None:
            raise InputError("SR_MEMORY_VECTOR_PROFILE: PC-base profile requires an index")
        if self.base_index_alias != (
            self.base_register is not None and self.index_register == self.base_register
        ):
            raise InputError("SR_MEMORY_VECTOR_PROFILE: alias classification is inconsistent")
        if self.indexed_axis and (
            self.base_register is None or self.index_register is None or self.base_index_alias
            or self.base_register >= 13 or self.index_register >= 13
            or not valid_index_axis(self.index_value)
        ):
            raise InputError("SR_MEMORY_VECTOR_PROFILE: indexed axis is invalid")

    @property
    def profile_kind(self) -> int:
        if self.indexed_axis:
            return SR_MEMORY_PROFILE_INDEX_AXIS
        if self.base_register is None:
            return 3
        return 2 if self.base_index_alias else 1


def encode_index_axis(shift: str | None, amount: int, *, add: bool, pre_index: bool) -> int:
    shifts = {None: 0, "lsl": 1, "lsr": 2, "asr": 3, "ror": 4}
    if shift not in shifts or not 0 <= amount < 64:
        raise InputError("SR_MEMORY_VECTOR_PROFILE: unsupported index transform")
    value = shifts[shift] | (amount << 3) | (int(not add) << 9) | (int(not pre_index) << 10)
    if not valid_index_axis(value):
        raise InputError("SR_MEMORY_VECTOR_PROFILE: unsupported index shift")
    return value


@dataclass(frozen=True, slots=True)
class SrControlVectorProfile:
    """Registers whose values form a register-derived control target.

    ``register_target``: ``register_a`` holds a landing slot address.
    ``table_index``: ``register_a`` holds a small table index (ARM only).
    ``sum_target``: ``register_a + register_b`` is a landing slot address.
    """

    kind: str
    register_a: int
    register_b: int | None = None
    isa_policy: str = "mixed"

    def __post_init__(self) -> None:
        if self.kind not in {"register_target", "table_index", "sum_target"}:
            raise InputError("SR_CONTROL_VECTOR_PROFILE: kind is invalid")
        if not 0 <= self.register_a < 15:
            raise InputError("SR_CONTROL_VECTOR_PROFILE: register A is invalid")
        if self.isa_policy not in SR_CONTROL_ISA_POLICIES:
            raise InputError("SR_CONTROL_VECTOR_PROFILE: ISA policy is invalid")
        if self.kind == "sum_target":
            if self.register_b is None or not 0 <= self.register_b < 15 or (
                self.register_b == self.register_a
            ):
                raise InputError("SR_CONTROL_VECTOR_PROFILE: sum registers are invalid")
        elif self.register_b is not None:
            raise InputError("SR_CONTROL_VECTOR_PROFILE: register B is only for sums")
        if self.kind == "table_index" and self.isa_policy != "arm":
            raise InputError("SR_CONTROL_VECTOR_PROFILE: a table index is ARM only")

    @property
    def profile_kind(self) -> int:
        return {
            "register_target": SR_CONTROL_PROFILE_REGISTER_TARGET,
            "table_index": SR_CONTROL_PROFILE_TABLE_INDEX,
            "sum_target": SR_CONTROL_PROFILE_SUM_TARGET,
        }[self.kind]

    @property
    def isa_policy_code(self) -> int:
        return SR_CONTROL_ISA_POLICIES[self.isa_policy]


def control_landing_slots() -> tuple[int, ...]:
    """Every 4-aligned landing address a control profile can produce."""

    return tuple(SR_CONTROL_LANDING_BASE + 4 * slot for slot in range(SR_CONTROL_LANDING_SLOTS))


@dataclass(frozen=True, slots=True)
class SrVectorInstance:
    isa: int
    encoding: bytes
    it_condition: int | None = None

    def __post_init__(self) -> None:
        if self.isa not in {SR_VECTOR_ISA_A32, SR_VECTOR_ISA_T16, SR_VECTOR_ISA_T32}:
            raise InputError("SR_VECTOR_INSTANCE: ISA is invalid")
        expected = 2 if self.isa == SR_VECTOR_ISA_T16 else 4
        if len(self.encoding) != expected:
            raise InputError("SR_VECTOR_INSTANCE: encoding size does not match ISA")
        if self.it_condition is not None and (
            self.isa == SR_VECTOR_ISA_A32 or not 0 <= self.it_condition <= 13
        ):
            raise InputError("SR_VECTOR_INSTANCE: IT condition is invalid")


class _NativeVectorInstance(ctypes.Structure):
    _fields_ = [
        ("isa", ctypes.c_uint32),
        ("encoding_size", ctypes.c_uint32),
        ("encoding", ctypes.c_uint8 * 4),
        ("it_condition", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8 * 3),
    ]


if ctypes.sizeof(_NativeVectorInstance) != 16 or ctypes.sizeof(_NativeState) != SR_STATE_BYTES:
    raise RuntimeError("SR vector-generator ABI size mismatch")


def build_native_vector_generator(
    output: Path,
    *,
    compiler: str = "aarch64-linux-gnu-gcc",
) -> Path:
    """Build the byte-identical C generator for the native host."""

    executable = shutil.which(compiler)
    if executable is None:
        raise ToolchainError(f"SR_VECTOR_COMPILER_MISSING: {compiler}")
    root = Path(__file__).resolve().parents[2]
    source = root / "native" / "sr_vectors" / "sr_vectors.c"
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    completed = subprocess.run(
        [
            executable,
            "-shared",
            "-fPIC",
            "-O2",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-march=armv8-a",
            str(source),
            "-o",
            str(output),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "native vector-generator build failed",
        )
        raise ToolchainError(f"SR_VECTOR_BUILD_FAILED: {detail}")
    return output


class NativeVectorGenerator:
    def __init__(self, library: Path):
        self.library = library.resolve()
        if not self.library.is_file():
            raise InputError(f"SR_VECTOR_LIBRARY: file is missing: {self.library}")
        self._native = ctypes.CDLL(str(self.library))
        self._generate = self._native.sr_generate_vector_batch_v1
        self._generate.restype = ctypes.c_int
        self._generate.argtypes = [
            ctypes.POINTER(_NativeVectorInstance),
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.POINTER(_NativeState),
        ]
        self._apply_control = self._native.sr_apply_control_vector_profile_v1
        self._apply_control.restype = ctypes.c_int
        self._apply_control.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.POINTER(_NativeState),
        ]
        self._apply_memory = self._native.sr_apply_memory_vector_profile_v1
        self._apply_memory.restype = ctypes.c_int
        self._apply_memory.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.POINTER(_NativeState),
        ]
        self._apply_memory_batch = self._native.sr_apply_memory_vector_profile_batch_v1
        self._apply_memory_batch.restype = ctypes.c_int
        self._apply_memory_batch.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.POINTER(_NativeState),
        ]
        self._generate_function = self._native.sr_generate_function_vector_v1
        self._generate_function.restype = ctypes.c_int
        self._generate_function.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(_NativeState),
        ]
        self._fill_function_memory = self._native.sr_fill_function_memory_v1
        self._fill_function_memory.restype = ctypes.c_int
        self._fill_function_memory.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_uint32,
        ]
        self._generate_function_profile = getattr(self._native, "sr_generate_function_vector_profile_v1", None)
        if self._generate_function_profile is not None:
            self._generate_function_profile.restype = ctypes.c_int
            self._generate_function_profile.argtypes = [ctypes.c_uint32, *self._generate_function.argtypes]
        self._fill_function_profile = getattr(self._native, "sr_fill_function_memory_profile_v1", None)
        if self._fill_function_profile is not None:
            self._fill_function_profile.restype = ctypes.c_int
            self._fill_function_profile.argtypes = [ctypes.c_uint32, *self._fill_function_memory.argtypes,
                                                   ctypes.c_uint32, ctypes.c_uint32]
        self._abstract_callee = self._native.sr_apply_abstract_callee_v1
        self._abstract_callee.restype = ctypes.c_int
        self._abstract_callee.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(_NativeState),
        ]

    def generate(
        self,
        instance: SrVectorInstance,
        seed: int,
        first_index: int,
        count: int,
        *,
        memory_profile: SrMemoryVectorProfile | None = None,
        control_profile: SrControlVectorProfile | None = None,
    ) -> tuple[SrExecutionState, ...]:
        if not 0 <= seed <= 0xFFFF_FFFF_FFFF_FFFF:
            raise InputError("SR_VECTOR_GENERATE: seed must fit uint64")
        if not 0 <= first_index <= 0xFFFF_FFFF_FFFF_FFFF:
            raise InputError("SR_VECTOR_GENERATE: first index must fit uint64")
        if not 0 <= count <= 1_000_000:
            raise InputError("SR_VECTOR_GENERATE: count is outside the batch limit")
        if count and first_index > 0xFFFF_FFFF_FFFF_FFFF - (count - 1):
            raise InputError("SR_VECTOR_GENERATE: index range overflows uint64")
        native_instance = _native_instance(instance)
        states = (_NativeState * max(1, count))()
        result = self._generate(
            ctypes.byref(native_instance), seed, first_index, count, states
        )
        if result:
            raise ToolchainError("SR_VECTOR_GENERATE: native generator rejected the request")
        if memory_profile is not None:
            index_register = (
                0xFFFF_FFFF
                if memory_profile.index_register is None
                else memory_profile.index_register
            )
            result = self._apply_memory_batch(
                memory_profile.profile_kind,
                0xFFFF_FFFF if memory_profile.base_register is None else memory_profile.base_register,
                index_register,
                memory_profile.index_value,
                memory_profile.minimum_alignment,
                first_index,
                count,
                states,
            )
            if result:
                raise ToolchainError(
                    "SR_MEMORY_VECTOR_PROFILE: native transform rejected the request"
                )
        if control_profile is not None:
            if memory_profile is not None:
                raise InputError("SR_VECTOR_GENERATE: memory and control profiles are exclusive")
            register_b = (
                0xFFFF_FFFF if control_profile.register_b is None else control_profile.register_b
            )
            for offset in range(count):
                result = self._apply_control(
                    control_profile.profile_kind,
                    control_profile.register_a,
                    register_b,
                    control_profile.isa_policy_code,
                    first_index + offset,
                    ctypes.byref(states[offset]),
                )
                if result:
                    raise ToolchainError(
                        "SR_CONTROL_VECTOR_PROFILE: native transform rejected the request"
                    )
        return tuple(_execution_state(states[index]) for index in range(count))

    def generate_function(
        self,
        profile: SrFunctionVectorProfile,
        seed: int,
        first_index: int,
        count: int,
        *, input_profile: str = "seeded",
    ) -> tuple[SrExecutionState, ...]:
        _check_function_counter(seed, first_index, count)
        profiles = {"seeded": 0, "bounded-object-v1": 1, "bounded-arguments-v1": 2}
        if input_profile not in profiles:
            raise InputError("SR_FUNCTION_VECTOR_GENERATE: unsupported input profile")
        generate = self._generate_function
        prefix = ()
        if input_profile != "seeded":
            if self._generate_function_profile is None:
                raise InputError("SR_FUNCTION_VECTOR_GENERATE: input profile is unavailable")
            generate = self._generate_function_profile
            prefix = (profiles[input_profile],)
        states = (_NativeState * max(1, count))()
        for offset in range(count):
            result = generate(
                *prefix,
                profile.function_entry,
                seed,
                first_index + offset,
                profile.stack_low,
                profile.stack_high,
                profile.heap_low,
                profile.heap_high,
                profile.return_sentinel,
                ctypes.byref(states[offset]),
            )
            if result:
                raise ToolchainError(
                    "SR_FUNCTION_VECTOR_GENERATE: native generator rejected the request"
                )
        return tuple(_execution_state(states[index]) for index in range(count))

    def fill_function_memory(
        self,
        *,
        seed: int,
        vector_index: int,
        guest_address: int,
        size: int,
        input_profile: str = "seeded",
        heap_low: int = 0,
        heap_high: int = 0,
        initial_sp: int | None = None,
    ) -> bytes:
        _check_function_counter(seed, vector_index, 1)
        profiles = {"seeded": 0, "bounded-object-v1": 1, "bounded-arguments-v1": 2}
        if input_profile not in profiles or not 0 <= heap_low <= 0xFFFF_FFFF or not 0 <= heap_high <= 0xFFFF_FFFF:
            raise InputError("SR_FUNCTION_MEMORY: unsupported input profile or heap range")
        if not 0 <= guest_address <= 0xFFFF_FFFF or not 0 <= size <= 64 * 1024 * 1024:
            raise InputError("SR_FUNCTION_MEMORY: address or size is invalid")
        if size and guest_address > 0x1_0000_0000 - size:
            raise InputError("SR_FUNCTION_MEMORY: range wraps uint32")
        output = (ctypes.c_uint8 * max(1, size))()
        if input_profile == "seeded":
            result = self._fill_function_memory(seed, vector_index, guest_address, output, size)
        else:
            if self._fill_function_profile is None:
                raise InputError("SR_FUNCTION_MEMORY: input profile is unavailable")
            result = self._fill_function_profile(profiles[input_profile], seed, vector_index,
                                                guest_address, output, size, heap_low, heap_high)
        if result:
            raise ToolchainError("SR_FUNCTION_MEMORY: native generator rejected the request")
        if input_profile == 'bounded-arguments-v1':
            bound = getattr(self._native,'sr_bound_function_stack_arguments_v1',None)
            if bound is None or type(initial_sp) is not int or not 0 <= initial_sp <= 0xffffffff:
                raise InputError('SR_FUNCTION_MEMORY: bounded arguments require a generated entry SP and updated generator')
            bound.argtypes = [ctypes.c_uint32,ctypes.c_uint64,ctypes.c_uint32,
                              ctypes.c_uint32,ctypes.POINTER(ctypes.c_uint8),ctypes.c_uint32]
            bound.restype = ctypes.c_int
            if bound(2,vector_index,initial_sp,guest_address,output,size):
                raise InputError('SR_FUNCTION_MEMORY: invalid bounded argument window')
        return bytes(output[:size])

    def apply_abstract_callee(
        self,
        state: SrExecutionState,
        *,
        seed: int,
        vector_index: int,
        event_index: int,
        event_kind: str,
        target: int,
    ) -> SrExecutionState:
        _check_function_counter(seed, vector_index, 1)
        if not 0 <= event_index <= 0xFFFF_FFFF or not 0 <= target <= 0xFFFF_FFFF:
            raise InputError("SR_ABSTRACT_CALLEE: event or target is invalid")
        kind = SR_FUNCTION_EVENT_KINDS.get(event_kind)
        if kind is None or event_kind == "return":
            raise InputError("SR_ABSTRACT_CALLEE: event kind is not a callee")
        native = _native_state(state)
        if self._abstract_callee(
            seed, vector_index, event_index, kind, target, ctypes.byref(native)
        ):
            raise ToolchainError("SR_ABSTRACT_CALLEE: native generator rejected the request")
        return _execution_state(native)


def _native_instance(instance: SrVectorInstance) -> _NativeVectorInstance:
    encoded = instance.encoding.ljust(4, b"\0")
    return _NativeVectorInstance(
        instance.isa,
        len(instance.encoding),
        (ctypes.c_uint8 * 4)(*encoded),
        0xFF if instance.it_condition is None else instance.it_condition,
    )


def _native_state(state: SrExecutionState) -> _NativeState:
    value = _NativeState()
    value.core[:] = state.core
    value.nzcv = state.nzcv
    value.fpscr = state.fpscr
    value.q_flag = state.q_flag
    value.ge_bits = state.ge_bits
    value.vectors[:] = state.vectors
    value.tpidruro = state.tpidruro
    value.exclusive_address = state.exclusive_address
    value.exclusive_value = state.exclusive_value
    value.errno_slot_address = state.errno_slot_address
    value.shadow_stack_pointer = state.shadow_stack_pointer
    value.exclusive_width = state.exclusive_width
    value.exclusive_valid = state.exclusive_valid
    return value


def _check_function_counter(seed: int, first_index: int, count: int) -> None:
    if not 0 <= seed <= 0xFFFF_FFFF_FFFF_FFFF:
        raise InputError("SR_FUNCTION_VECTOR_GENERATE: seed must fit uint64")
    if not 0 <= first_index <= 0xFFFF_FFFF_FFFF_FFFF:
        raise InputError("SR_FUNCTION_VECTOR_GENERATE: index must fit uint64")
    if not 0 <= count <= 1_000_000:
        raise InputError("SR_FUNCTION_VECTOR_GENERATE: count is outside the batch limit")
    if count and first_index > 0xFFFF_FFFF_FFFF_FFFF - (count - 1):
        raise InputError("SR_FUNCTION_VECTOR_GENERATE: index range overflows uint64")


def _execution_state(value: _NativeState) -> SrExecutionState:
    return SrExecutionState(
        core=tuple(value.core),
        nzcv=value.nzcv,
        fpscr=value.fpscr,
        q_flag=value.q_flag,
        ge_bits=value.ge_bits,
        vectors=bytes(value.vectors),
        tpidruro=value.tpidruro,
        exclusive_address=value.exclusive_address,
        exclusive_value=value.exclusive_value,
        errno_slot_address=value.errno_slot_address,
        shadow_stack_pointer=value.shadow_stack_pointer,
        exclusive_width=value.exclusive_width,
        exclusive_valid=value.exclusive_valid,
    )
