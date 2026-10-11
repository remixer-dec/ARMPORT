"""Native AArch64 SR-B3 product-function runner bindings."""

from __future__ import annotations

import ctypes
import shutil
import struct
import subprocess
import threading
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import InputError, ToolchainError
from .io import read_jsonl
from .sr_verify_fn import (
    SR_FUNCTION_ABI_VERSION,
    SR_FUNCTION_EXECUTION_SEMANTICS_VERSION,
    SR_FUNCTION_INPUT_HEADER_BYTES,
    SR_FUNCTION_INPUT_MAGIC,
    SrFunctionBatchResult,
    parse_function_output,
)


SR_FUNCTION_TARGET_ABI_VERSION = 1
SR_FUNCTION_TARGET_FROM_W16 = 1
_INPUT_HEADER = struct.Struct("<16I2Q12I")


@dataclass(frozen=True, slots=True)
class SrTargetIntercept:
    host_address: int
    guest_address: int
    kind: int
    target: int
    resume_address: int = 0
    dynamic_target: bool = False
    caller_return_address: int = 0
    veneer_r12: int | None = None

    def __post_init__(self) -> None:
        scalars = (
            self.guest_address, self.kind, self.target, self.resume_address,
        )
        if self.host_address <= 0 or self.host_address % 4 or (
            self.caller_return_address < 0 or self.caller_return_address % 4
        ):
            raise InputError("SR_FUNCTION_TARGET: host intercept address is invalid")
        if any(not 0 <= value <= 0xFFFF_FFFF for value in scalars):
            raise InputError("SR_FUNCTION_TARGET: intercept value does not fit uint32")
        if self.kind not in {1, 2, 3, 5, 6}:
            raise InputError("SR_FUNCTION_TARGET: intercept kind is invalid")
        if self.dynamic_target and self.kind != 1:
            raise InputError("SR_FUNCTION_TARGET: only function dispatch may be dynamic")
        if self.veneer_r12 is not None and (type(self.veneer_r12) is not int
                or not 0 <= self.veneer_r12 <= 0xffffffff or self.kind not in {1,2,5,6} or self.dynamic_target):
            raise InputError('SR_FUNCTION_TARGET: invalid import veneer effect')
        # Dynamic FUNCTION is the existing dispatch carrier tag, not the
        # destination's event role. Native resolution obtains FUNCTION/IMPORT
        # and its canonical event target from the immutable source table.


@dataclass(frozen=True, slots=True)
class SrTargetPcRange:
    """Local host-to-guest map used for architectural fault PCs."""

    host_start: int
    host_end: int
    guest_pc: int
    fault_alignment: int = 1

    def __post_init__(self) -> None:
        if (
            self.host_start <= 0 or self.host_end <= self.host_start
            or self.host_start % 4 or self.host_end % 4
            or not 0 <= self.guest_pc <= 0xFFFF_FFFF
            or self.fault_alignment not in {1, 2, 4, 8, 16, 32}
        ):
            raise InputError("SR_FUNCTION_TARGET: PC range is invalid")


class _NativeTargetIntercept(ctypes.Structure):
    _fields_ = [
        ("host_address", ctypes.c_size_t),
        ("caller_return_address", ctypes.c_size_t),
        ("guest_address", ctypes.c_uint32),
        ("kind", ctypes.c_uint32),
        ("target", ctypes.c_uint32),
        ("resume_address", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


if ctypes.sizeof(_NativeTargetIntercept) != 40:
    raise RuntimeError("SR function target intercept ABI size mismatch")


class _NativeTargetPcRange(ctypes.Structure):
    _fields_ = [
        ("host_start", ctypes.c_size_t),
        ("host_end", ctypes.c_size_t),
        ("guest_pc", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
    ]


@dataclass(frozen=True, slots=True)
class SrTargetNativeEntry:
    host_address: int
    guest_address: int
    isa: int

    def __post_init__(self):
        if (self.host_address <= 0 or self.host_address % 4 or self.isa not in {1, 2}
            or not 0 <= self.guest_address <= 0xffffffff
            or self.guest_address % (4 if self.isa == 1 else 2)):
            raise InputError('SR_FUNCTION_TARGET: invalid native entry')


class _NativeTargetNativeEntry(ctypes.Structure):
    _fields_ = [('host_address', ctypes.c_size_t), ('guest_address', ctypes.c_uint32),
                ('isa', ctypes.c_uint32)]


if ctypes.sizeof(_NativeTargetPcRange) != 24:
    raise RuntimeError("SR function target PC map ABI size mismatch")


@dataclass(frozen=True, slots=True)
class SrProductEntry:
    function_id: str
    symbol: str
    guest_address: int
    kind: str
    host_address: int
    isa: int


class SrProductFunctionImage:
    """Loaded B1 interception image with reversible entry-NOP patching."""

    def __init__(
        self,
        library: Path,
        entries_path: Path,
        runner: "NativeFunctionTargetRunner",
        *,
        shipped_intercepts: Sequence[str] | None = None,
    ) -> None:
        self._shipped = None
        if shipped_intercepts is None:
            self._library = ctypes.CDLL(str(library.resolve()), mode=ctypes.RTLD_LOCAL)
        else:
            from .sr_shipped_elf import ShippedElfImage
            self._shipped = ShippedElfImage(library, required_symbols=shipped_intercepts)
            self._shipped.install_intercepts(shipped_intercepts, runner)
            self._library = None
        self._runner = runner
        entries = []
        continuations = 0
        seen_symbols: set[str] = set()
        for record in read_jsonl(entries_path):
            symbol = record.get("symbol")
            if not isinstance(symbol, str):
                raise InputError("SR_FUNCTION_TARGET_IMAGE: entry symbol is invalid")
            if symbol.startswith("sr_fc_"):
                continuations += 1
                continue
            if not symbol.startswith("sr_f_"):
                raise InputError("SR_FUNCTION_TARGET_IMAGE: unknown entry symbol class")
            if symbol in seen_symbols:
                raise InputError("SR_FUNCTION_TARGET_IMAGE: entry symbol is duplicated")
            seen_symbols.add(symbol)
            function_id = str(record.get("function", ""))
            guest = record.get("guest")
            kind = str(record.get("kind", ""))
            mode = str(record.get("mode", "arm"))
            if not function_id or type(guest) is not int or not 0 <= guest <= 0xFFFF_FFFF:
                raise InputError("SR_FUNCTION_TARGET_IMAGE: entry record is invalid")
            if mode not in {"arm", "thumb"}:
                raise InputError("SR_FUNCTION_TARGET_IMAGE: entry ISA is invalid")
            entries.append(SrProductEntry(
                function_id=function_id,
                symbol=symbol,
                guest_address=guest,
                kind=kind,
                host_address=self.symbol_address(symbol),
                isa=1 if mode == "arm" else 2,
            ))
        self.entries = tuple(sorted(entries, key=lambda item: item.host_address))
        self.continuation_count = continuations
        if not self.entries or len({item.host_address for item in self.entries}) != len(self.entries):
            raise InputError("SR_FUNCTION_TARGET_IMAGE: host entries are absent or aliased")
        primary = {
            item.function_id for item in self.entries
            if item.kind == "primary_function_entry"
        }
        owners = {item.function_id for item in self.entries}
        if primary != owners:
            raise InputError("SR_FUNCTION_TARGET_IMAGE: primary function ownership is incomplete")
        self.function_ids = frozenset(primary)
        self.entries_by_symbol = {item.symbol: item for item in self.entries}
        grouped_entries: dict[str, list[SrProductEntry]] = {}
        for item in self.entries:
            grouped_entries.setdefault(item.function_id, []).append(item)
        self.entries_by_function = {
            function_id: tuple(values)
            for function_id, values in grouped_entries.items()
        }
        self.primary_by_function = {
            function_id: next(
                item for item in self.entries_by_function[function_id]
                if item.kind == "primary_function_entry"
            )
            for function_id in self.function_ids
        }
        self._active_function_ids: frozenset[str] | None = None
        self._runner.patch_entries(tuple(
            (item.host_address, True) for item in self.entries
        ))

    def symbol_address(self, name: str) -> int:
        if not name or not name.replace("_", "a").replace(".", "a").replace("$", "a").isalnum():
            raise InputError("SR_FUNCTION_TARGET_IMAGE: symbol name is invalid")
        if self._shipped is not None:
            return self._shipped.symbol_address(name)
        try:
            symbol = getattr(self._library, name)
        except AttributeError as failure:
            raise InputError(
                f"SR_FUNCTION_TARGET_IMAGE: linked symbol is absent: {name}"
            ) from failure
        address = ctypes.cast(symbol, ctypes.c_void_p).value
        if address is None:
            raise InputError(
                f"SR_FUNCTION_TARGET_IMAGE: linked symbol has no address: {name}"
            )
        return address

    @property
    def native_library(self) -> ctypes.CDLL:
        """Expose the loaded image for typed, coverage-only data symbols."""

        if self._library is None:
            raise InputError('SR_FUNCTION_TARGET_IMAGE: shipped product has no coverage instrumentation')
        return self._library

    def configure(self, function_id: str, *, native_owners: Sequence[str] = ()) -> dict[str, int]:
        active_ids = frozenset((function_id, *native_owners))
        if not active_ids <= self.function_ids:
            raise InputError("SR_FUNCTION_TARGET_IMAGE: function owner is absent")
        active_entries = tuple(item for owner in sorted(active_ids)
                               for item in self.entries_by_function[owner])
        if self._active_function_ids is None:
            patches = tuple(
                (item.host_address, False)
                for item in self.entries
                if item.function_id not in active_ids
            )
        elif self._active_function_ids == active_ids:
            patches = ()
        else:
            patches = tuple(sorted((
                *((item.host_address, False) for owner in self._active_function_ids - active_ids
                  for item in self.entries_by_function[owner]),
                *((item.host_address, True) for owner in active_ids - self._active_function_ids
                  for item in self.entries_by_function[owner]),
            )))
        if patches:
            self._runner.patch_entries(patches)
        self._active_function_ids = active_ids
        if self._shipped is not None:
            self._shipped.assert_owner_bytes(tuple(item.host_address for item in active_entries))
        active = len(active_entries)
        return {
            "function_entries": len(self.entries),
            "active_owner_entries": active,
            "intercepted_entries": len(self.entries) - active,
            "continuations_unpatched": self.continuation_count,
        }

    def restore(self) -> None:
        if self._active_function_ids is None:
            return
        self._runner.patch_entries(tuple(
            (item.host_address, True)
            for item in self.entries
            if item.function_id not in self._active_function_ids
        ))
        self._active_function_ids = None
        if self._shipped is not None:
            self._shipped.assert_translated_bytes()


def build_native_function_target(
    output: Path,
    *,
    extra_sources: Sequence[Path] = (),
) -> Path:
    """Build the local AArch64 target runner and optional linked fixtures."""

    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_FUNCTION_TARGET_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    sources = (
        root / "native/sr_function/function_target.c",
        root / "native/sr_vectors/sr_vectors.c",
        root / "native/sr_form_exec/sr_form_exec.S",
        *(Path(value).resolve() for value in extra_sources),
    )
    command = [
        compiler,
        "-shared",
        "-fPIC",
        "-O2",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-march=armv8-a",
        "-Wl,-Bsymbolic",
        "-I",
        str(root / "native/sr_function"),
        "-I",
        str(root / "native/sr_form_exec"),
        "-I",
        str(root / "native/sr_vectors"),
        *(str(value) for value in sources),
        "-o",
        str(output),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "native function target build failed",
        )
        raise ToolchainError(f"SR_FUNCTION_TARGET_BUILD_FAILED: {detail}")
    return output


class NativeFunctionTargetRunner:
    def __init__(self, library: Path):
        self._library = ctypes.CDLL(str(library.resolve()))
        try:
            abi_version = self._library.sr_function_target_abi_version_v1
            semantics_version = (
                self._library.sr_function_target_execution_semantics_version_v1
            )
        except AttributeError as failure:
            raise InputError(
                "SR_FUNCTION_TARGET: runner contract is stale or absent"
            ) from failure
        abi_version.argtypes = []
        abi_version.restype = ctypes.c_uint32
        semantics_version.argtypes = []
        semantics_version.restype = ctypes.c_uint32
        if (
            abi_version() != SR_FUNCTION_ABI_VERSION
            or semantics_version() != SR_FUNCTION_EXECUTION_SEMANTICS_VERSION
        ):
            raise InputError(
                "SR_FUNCTION_TARGET: runner ABI or execution semantics is stale"
            )
        self._execute = self._library.sr_function_target_batch_v1
        self._execute.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.c_void_p,
            ctypes.POINTER(_NativeTargetIntercept),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_size_t),
        ]
        self._execute.restype = ctypes.c_int
        self._patch = self._library.sr_function_target_patch_entries_v1
        self._patch.argtypes = [
            ctypes.POINTER(ctypes.c_size_t),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        ]
        self._patch.restype = ctypes.c_int
        self._set_pc_map = self._library.sr_function_target_set_pc_map_v1
        self._set_pc_map.argtypes = [
            ctypes.POINTER(_NativeTargetPcRange), ctypes.c_size_t,
        ]
        self._set_pc_map.restype = ctypes.c_int
        self._pc_map_storage = None
        self._set_native_entries = getattr(self._library, 'sr_function_target_set_native_entries_v1', None)
        if self._set_native_entries is not None:
            self._set_native_entries.argtypes = [ctypes.POINTER(_NativeTargetNativeEntry), ctypes.c_size_t]
            self._set_native_entries.restype = ctypes.c_int
        self._output_buffer = None
        self._execution_lock = threading.Lock()
        profile_version = getattr(self._library, "sr_function_target_input_profile_version_v1", None)
        if profile_version is not None:
            profile_version.argtypes = []
            profile_version.restype = ctypes.c_uint32
        self.input_profile_version = profile_version() if profile_version is not None else 0
        argument_profile = getattr(self._library,'sr_function_target_stack_argument_profile_version_v1',None)
        if argument_profile is not None:
            argument_profile.argtypes = []
            argument_profile.restype = ctypes.c_uint32
        self.stack_argument_profile_version = argument_profile() if argument_profile is not None else 0
        noreturn_version = getattr(self._library, 'sr_function_target_noreturn_boundary_version_v1', None)
        if noreturn_version is not None:
            noreturn_version.argtypes = []
            noreturn_version.restype = ctypes.c_uint32
        self.noreturn_boundary_version = noreturn_version() if noreturn_version is not None else 0
        veneer_version = getattr(self._library,'sr_function_target_import_veneer_version_v1',None)
        if veneer_version is not None:
            veneer_version.argtypes = []
            veneer_version.restype = ctypes.c_uint32
        self.import_veneer_version = veneer_version() if veneer_version is not None else 0
        self.last_failure_context: dict[str, object] | None = None
        self._failure_context = getattr(self._library, "sr_function_target_failure_context_v1", None)
        self._failure_trace = getattr(self._library, 'sr_function_target_failure_trace_v1', None)
        if self._failure_trace is not None:
            self._failure_trace.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t]
            self._failure_trace.restype = ctypes.c_uint32
        if self._failure_context is not None:
            self._failure_context.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t]
            self._failure_context.restype = ctypes.c_int

    def symbol_address(self, name: str) -> int:
        if not name or not name.replace("_", "a").isalnum():
            raise InputError("SR_FUNCTION_TARGET: symbol name is invalid")
        try:
            symbol = getattr(self._library, name)
        except AttributeError as failure:
            raise InputError(f"SR_FUNCTION_TARGET: symbol is absent: {name}") from failure
        address = ctypes.cast(symbol, ctypes.c_void_p).value
        if address is None:
            raise InputError(f"SR_FUNCTION_TARGET: symbol has no address: {name}")
        return address

    def patch_entries(self, entries: Sequence[tuple[int, bool]]) -> None:
        ordered = tuple(sorted(entries))
        if tuple(entries) != ordered or len({address for address, _ in ordered}) != len(ordered):
            raise InputError("SR_FUNCTION_TARGET: entry patches are not unique and ordered")
        addresses = (ctypes.c_size_t * len(ordered))(*(
            address for address, _ in ordered
        ))
        active = (ctypes.c_uint8 * len(ordered))(*(
            int(value) for _, value in ordered
        ))
        error = self._patch(addresses, active, len(ordered))
        if error:
            raise InputError(f"SR_FUNCTION_TARGET: entry patch failed with errno {error}")

    def execute(
        self,
        batch: bytes | bytearray,
        *,
        function_entry: int,
        intercepts: Sequence[SrTargetIntercept],
        pc_map: Sequence[SrTargetPcRange] = (),
        native_entries: Sequence[SrTargetNativeEntry] = (),
    ) -> SrFunctionBatchResult:
        # Native execution is process-global and installs signal handlers.
        # Fail closed on concurrent use before touching reusable scratch space.
        if not self._execution_lock.acquire(blocking=False):
            raise InputError("SR_FUNCTION_TARGET: runner is already executing")
        try:
            return self._execute_serial(
                batch, function_entry=function_entry, intercepts=intercepts, pc_map=pc_map,
                native_entries=native_entries,
            )
        finally:
            self._execution_lock.release()

    def _execute_serial(
        self, batch: bytes | bytearray, *, function_entry: int,
        intercepts: Sequence[SrTargetIntercept], pc_map: Sequence[SrTargetPcRange],
        native_entries: Sequence[SrTargetNativeEntry],
    ) -> SrFunctionBatchResult:
        self.last_failure_context = None
        if len(batch) < SR_FUNCTION_INPUT_HEADER_BYTES:
            raise InputError("SR_FUNCTION_TARGET: batch is truncated")
        header = _INPUT_HEADER.unpack_from(batch)
        if header[0] != SR_FUNCTION_INPUT_MAGIC or header[3] != len(batch):
            raise InputError("SR_FUNCTION_TARGET: batch binding is invalid")
        if (header[4] not in {0, 1, 2} or header[4] and self.input_profile_version != 1
            or header[4] == 2 and self.stack_argument_profile_version != 1):
            raise InputError("SR_FUNCTION_TARGET: unsupported input profile")
        if self.noreturn_boundary_version != 1 and any(
            struct.unpack_from('<4I', batch, header[19] + index * 16)[2] in {5, 6}
            for index in range(header[14])):
            raise InputError('SR_FUNCTION_TARGET: noreturn boundary is unavailable')
        max_output_bytes = header[27]
        if not 96 <= max_output_bytes <= 64 * 1024 * 1024:
            raise InputError("SR_FUNCTION_TARGET: output limit is invalid")
        ordered = tuple(sorted(
            intercepts,
            key=lambda item: (item.host_address, item.caller_return_address),
        ))
        keys = tuple(
            (item.host_address, item.caller_return_address) for item in ordered
        )
        if tuple(intercepts) != ordered or len(set(keys)) != len(keys):
            raise InputError("SR_FUNCTION_TARGET: intercept bindings are not unique and ordered")
        native = (_NativeTargetIntercept * len(ordered))(*(
            _NativeTargetIntercept(
                item.host_address,
                item.caller_return_address,
                item.guest_address,
                item.kind,
                item.target,
                item.resume_address,
                (SR_FUNCTION_TARGET_FROM_W16 if item.dynamic_target else 0) | (2 if item.veneer_r12 is not None else 0),
                item.veneer_r12 if item.veneer_r12 is not None else 0,
            )
            for item in ordered
        ))
        if self.import_veneer_version != 1 and any(item.veneer_r12 is not None for item in ordered):
            raise InputError('SR_FUNCTION_TARGET: import veneer support is unavailable')
        ranges = tuple(pc_map)
        if any(
            item.host_start < previous.host_end
            for previous, item in zip(ranges, ranges[1:])
        ):
            raise InputError("SR_FUNCTION_TARGET: PC map ranges overlap")
        self._pc_map_storage = (_NativeTargetPcRange * len(ranges))(*(
            _NativeTargetPcRange(
                item.host_start, item.host_end, item.guest_pc, item.fault_alignment,
            )
            for item in ranges
        ))
        map_error = self._set_pc_map(
            self._pc_map_storage if ranges else None, len(ranges),
        )
        if map_error:
            self._pc_map_storage = None
            raise InputError(f"SR_FUNCTION_TARGET: PC map setup failed with errno {map_error}")
        input_type = ctypes.c_uint8 * len(batch)
        # Coverage owns one mutable encoded template and changes only generator
        # coordinates between synchronous calls; its image payload need not be
        # copied on every attempt. Immutable public inputs retain the copy path.
        input_buffer = (input_type.from_buffer(batch) if isinstance(batch, bytearray)
                        else input_type.from_buffer_copy(batch))
        if self._output_buffer is None or len(self._output_buffer) < max_output_bytes:
            self._output_buffer = (ctypes.c_uint8 * max_output_bytes)()
        output_buffer = self._output_buffer
        output_size = ctypes.c_size_t()
        try:
            entries = tuple(native_entries)
            keys = tuple((item.guest_address, item.isa) for item in entries)
            if keys != tuple(sorted(set(keys))):
                raise InputError('SR_FUNCTION_TARGET: native entries are not unique and ordered')
            if entries and self._set_native_entries is None:
                raise InputError('SR_FUNCTION_TARGET: native helper composition is unavailable')
            # Never permit a native owner to retain an opaque boundary at the
            # same source entry. SVC is an owned instruction, not a callee role.
            # The portable table is ordered by (address, ISA). Validate only
            # the small active set, O(active entries * log(boundaries)); legacy
            # calls perform no new scan of the complete boundary table.
            for key in keys:
                low, high = 0, header[14]
                while low < high:
                    middle = (low + high) // 2
                    row = struct.unpack_from('<4I', batch, header[19] + middle * 16)
                    if (row[0] & ~1, row[1]) < key:
                        low = middle + 1
                    else:
                        high = middle
                if low < header[14]:
                    row = struct.unpack_from('<4I', batch, header[19] + low * 16)
                    if (row[0] & ~1, row[1]) == key and row[2] != 3:
                        raise InputError('SR_FUNCTION_TARGET: native entry conflicts with opaque source role')
            native_storage = (_NativeTargetNativeEntry * len(entries))(*(
                _NativeTargetNativeEntry(item.host_address, item.guest_address, item.isa)
                for item in entries))
            if self._set_native_entries is not None and self._set_native_entries(
                    native_storage if entries else None, len(entries)):
                raise InputError('SR_FUNCTION_TARGET: native entry setup failed')
            error = self._execute(
                input_buffer,
                len(batch),
                function_entry,
                native,
                len(native),
                output_buffer,
                max_output_bytes,
                ctypes.byref(output_size),
            )
        finally:
            if self._set_native_entries is not None:
                self._set_native_entries(None, 0)
            self._set_pc_map(None, 0)
            self._pc_map_storage = None
        if error:
            raise InputError(f"SR_FUNCTION_TARGET: native runner failed with errno {error}")
        if self._failure_context is not None:
            values = (ctypes.c_uint32 * 3)()
            if self._failure_context(values, 3):
                raise InputError("SR_FUNCTION_TARGET: failure metadata is unavailable")
            reasons = {1:"unbound_entry_trap", 2:"inaccessible_event_stack", 3:"invalid_call_link",
                       4:"unadmitted_dynamic_target", 5:"invalid_intercept_kind",
                       6:"abstract_state_failure", 7:"inaccessible_return_stack"}
            if values[0]:
                self.last_failure_context = {"reason":reasons.get(values[0], "unknown"),
                                             "guest_sp":values[1], "target_or_link":values[2]}
        if not 96 <= output_size.value <= max_output_bytes:
            raise InputError("SR_FUNCTION_TARGET: native output size is invalid")
        raw = ctypes.string_at(output_buffer, output_size.value)
        if struct.unpack_from('<I', raw, 16)[0] != 0 and self._failure_trace is not None:
            trace = (ctypes.c_uint32 * 192)()
            count = self._failure_trace(trace, 64)
            if count > 64:
                raise InputError('SR_FUNCTION_TARGET: invalid failure trace extent')
            if count:
                self.last_failure_context = dict(self.last_failure_context or {},
                    event_trace=[tuple(trace[i*3:i*3+3]) for i in range(count)])
        try:
            return parse_function_output(raw)
        except InputError as failure:
            values = struct.unpack_from("<16IQ6I", raw)
            raise InputError(
                "SR_FUNCTION_TARGET: malformed native output "
                f"(actual={len(raw)}, declared={values[3]}, results={values[5]}, "
                f"events={values[6]}, changes={values[7]}, "
                f"offsets={values[9]}/{values[10]}/{values[11]})"
            ) from failure
