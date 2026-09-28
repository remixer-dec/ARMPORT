"""Shared native vector-generator binding for SR qualification."""

from __future__ import annotations

import ctypes
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .errors import InputError, ToolchainError
from .sr_device_oracle import SR_VECTOR_ISA_A32, SR_VECTOR_ISA_T16, SR_VECTOR_ISA_T32
from .sr_target_exec import SR_STATE_BYTES, SrExecutionState, _NativeState


SR_VECTOR_GENERATOR_VERSION = 6


@dataclass(frozen=True, slots=True)
class SrMemoryVectorProfile:
    base_register: int | None
    index_register: int | None = None
    index_value: int = 0
    base_index_alias: bool = False
    minimum_alignment: int = 1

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

    @property
    def profile_kind(self) -> int:
        if self.base_register is None:
            return 3
        return 2 if self.base_index_alias else 1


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

    def generate(
        self,
        instance: SrVectorInstance,
        seed: int,
        first_index: int,
        count: int,
        *,
        memory_profile: SrMemoryVectorProfile | None = None,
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
            for offset in range(count):
                result = self._apply_memory(
                    memory_profile.profile_kind,
                    0xFFFF_FFFF if memory_profile.base_register is None else memory_profile.base_register,
                    index_register,
                    memory_profile.index_value,
                    memory_profile.minimum_alignment,
                    first_index + offset,
                    ctypes.byref(states[offset]),
                )
                if result:
                    raise ToolchainError("SR_MEMORY_VECTOR_PROFILE: native transform rejected the request")
        return tuple(_execution_state(states[index]) for index in range(count))


def _native_instance(instance: SrVectorInstance) -> _NativeVectorInstance:
    encoded = instance.encoding.ljust(4, b"\0")
    return _NativeVectorInstance(
        instance.isa,
        len(instance.encoding),
        (ctypes.c_uint8 * 4)(*encoded),
        0xFF if instance.it_condition is None else instance.it_condition,
    )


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
