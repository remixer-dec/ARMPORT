"""Compact host preparation through a GIL-releasing C ABI.

Indexes are immutable and fork-shareable. Each thread owns one reusable bitmap
and output buffer. Returned tables own immutable bytes, safe across async jobs.
"""
from __future__ import annotations

import ctypes as C
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from pathlib import Path

from .errors import InputError, ToolchainError

_ROW = struct.Struct('<4I')
_LIMIT = 128 * 1024 * 1024
_SOURCE = Path(__file__).resolve().parents[2]/'native/sr_prepare/intercepts.cpp'


class NativePreparationUnavailable(ToolchainError):
    """The optional host backend cannot be built or loaded."""

    def __init__(self, reason_code: str, detail: str):
        self.reason_code = reason_code
        super().__init__(f'SR_PREPARE: {reason_code}: {detail}')


def build_function_preparer(output: Path) -> Path:
    compiler = shutil.which('c++')
    if compiler is None:
        raise NativePreparationUnavailable('COMPILER_MISSING', 'C++ compiler missing')
    if not _SOURCE.is_file():
        raise NativePreparationUnavailable('SOURCE_MISSING', 'intercepts.cpp missing')
    output = output.resolve()
    try:
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as temporary:
            built = Path(temporary)/'prepare.so'
            result = subprocess.run([compiler, '-std=c++17', '-O3', '-shared', '-fPIC',
                                     '-Wall', '-Wextra', '-Werror', str(_SOURCE), '-o', str(built)],
                                    capture_output=True, text=True)
            if result.returncode:
                raise NativePreparationUnavailable('BUILD_FAILED', result.stderr[:2000])
            built.replace(output)
    except OSError as error:
        raise NativePreparationUnavailable('BUILD_UNAVAILABLE', str(error)) from error
    return output


def optional_function_preparer(output: Path, rows) -> tuple[NativeInterceptIndex | None, str | None]:
    """Prefer C++; fall back only during backend setup, never on bad input.

    The caller retains its Python index when the native backend is unavailable.
    Input validation, native allocation and selection errors still propagate.
    """
    try:
        return NativeInterceptIndex(build_function_preparer(output), rows), None
    except NativePreparationUnavailable as error:
        return None, error.reason_code


def _check(code):
    if code:
        raise InputError('SR_PREPARE: '+{1:'invalid buffer extent', 2:'invalid intercept table',
                                       3:'allocation or mapping failed'}.get(code,'native failure'))


class _Scratch:
    def __init__(self, library, count):
        self.library = library
        self.handle = C.c_void_p()
        _check(library.sr_prepare_scratch(count, C.byref(self.handle)))
        self.buffer = bytearray()

    def __del__(self):
        if getattr(self, 'handle', None):
            self.library.sr_prepare_scratch_free(self.handle)


class NativeInterceptIndex:
    def __init__(self, library: Path, rows):
        if sys.byteorder != 'little':
            raise NativePreparationUnavailable('HOST_UNSUPPORTED', 'little endian host required')
        self.library_path = Path(library)
        try:
            self.lib = lib = C.CDLL(str(self.library_path.resolve()))
        except OSError as error:
            raise NativePreparationUnavailable('LIBRARY_UNAVAILABLE', str(error)) from error
        for name, args, result in (
            ('sr_prepare_version', [], C.c_uint),
            ('sr_prepare_index', [C.c_void_p,C.c_size_t,C.POINTER(C.c_void_p)],C.c_int),
            ('sr_prepare_index_free',[C.c_void_p],None),
            ('sr_prepare_scratch',[C.c_size_t,C.POINTER(C.c_void_p)],C.c_int),
            ('sr_prepare_scratch_free',[C.c_void_p],None),
            ('sr_prepare_select',[C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,
                C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)],C.c_int),
            ('sr_prepare_copy_prefix', [C.c_void_p,C.c_size_t,C.c_size_t,
                C.c_void_p,C.c_size_t,C.c_size_t,C.POINTER(C.c_size_t),C.POINTER(C.c_size_t)],C.c_int),
            ('sr_prepare_artifact_patch', [C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t,
                C.c_size_t,C.c_size_t,C.c_void_p,C.c_void_p,C.c_void_p,C.c_size_t,
                C.POINTER(C.c_size_t)],C.c_int),
        ):
            try:
                fn = getattr(lib,name)
            except AttributeError as error:
                raise NativePreparationUnavailable('ABI_UNSUPPORTED', f'missing symbol {name}') from error
            fn.argtypes=args; fn.restype=result
        if lib.sr_prepare_version() != 1:
            raise NativePreparationUnavailable('ABI_UNSUPPORTED', 'unsupported native ABI')
        rows = tuple(rows)
        if len(rows)>_LIMIT//16:
            raise InputError('SR_PREPARE: intercept limit exceeded')
        self.handle = C.c_void_p()
        raw = b''.join(_ROW.pack(r.guest_address,r.isa,r.intercept_kind,r.target) for r in rows)
        _check(lib.sr_prepare_index(raw,len(rows),C.byref(self.handle)))
        self.count = len(rows)
        self.ids = {(r.guest_address & ~1,r.isa):i for i,r in enumerate(rows)}
        self.row_roles = tuple((r.intercept_kind, r.target) for r in rows)
        self.role_counts = MappingProxyType(Counter(self.row_roles))
        self.specials = tuple(r for r in rows if r.intercept_kind in (3,4))
        self.local = threading.local()

    def __del__(self):
        if getattr(self,'handle',None):
            self.lib.sr_prepare_index_free(self.handle)

    def select(self, excluded, extras):
        """Filter dense IDs in O(exclusions), then copy retained wire spans.

        The native bitmap and output workspace belong to this calling thread.
        An immutable copy leaves that workspace before it can be reused.
        """
        excluded = frozenset(excluded)
        ids = tuple(self.ids[key] for key in excluded if key in self.ids)
        extra = tuple(extras)
        raw = b''.join(_ROW.pack(r.guest_address,r.isa,r.intercept_kind,r.target) for r in extra)
        scratch = getattr(self.local,'scratch',None)
        if scratch is None:
            scratch = self.local.scratch = _Scratch(self.lib,self.count)
        size = (self.count+len(extra))*16
        if size>_LIMIT:
            raise InputError('SR_PREPARE: intercept limit exceeded')
        if len(scratch.buffer)<max(1,size):
            scratch.buffer = bytearray(max(1,size))
        output = (C.c_ubyte*len(scratch.buffer)).from_buffer(scratch.buffer)
        excluded_ids = (C.c_uint32*len(ids))(*ids)
        written = C.c_size_t()
        _check(self.lib.sr_prepare_select(self.handle,scratch.handle,excluded_ids,len(ids),
            raw,len(extra),output,len(scratch.buffer),C.byref(written)))
        data = bytes(memoryview(scratch.buffer)[:written.value])
        changes = Counter((r.intercept_kind,r.target) for r in extra)
        changes.subtract(self.row_roles[i] for i in ids)
        specials = tuple(r for r in self.specials if (r.guest_address & ~1,r.isa) not in excluded)+extra
        return NativeIntercepts._validated(data,self,changes,specials)


class NativeArtifactPreparer:
    """Exact transport deltas over borrowed immutable bytes; no execution reuse.

    The configured CDLL releases the GIL. Each broker thread owns reusable
    native scratch and a bounded output buffer, with no full-image input copy.
    """
    def __init__(self, index: NativeInterceptIndex):
        self.lib = index.lib
        self.local = threading.local()

    def copy_prefix(self, batch: bytes, base):
        offset = struct.unpack_from('<I', batch, 92)[0]
        prefix, previous = C.c_size_t(), C.c_size_t()
        code = self.lib.sr_prepare_copy_prefix(batch, len(batch), offset,
            base[1], len(base[1]), base[2], C.byref(prefix), C.byref(previous))
        if code == 4:
            return None
        _check(code)
        return prefix.value, previous.value

    def patch(self, batch: bytes, identity: str, base, prefix):
        capacity = 84 + prefix[0]
        if not 84 <= capacity <= _LIMIT:
            raise InputError('SR_PREPARE: invalid patch capacity')
        buffer = getattr(self.local, 'output', None)
        if buffer is None or len(buffer) < capacity:
            buffer = self.local.output = C.create_string_buffer(capacity)
        current_identity, previous_identity = bytes.fromhex(identity), bytes.fromhex(base[0])
        if len(current_identity) != 32 or len(previous_identity) != 32:
            raise InputError('SR_PREPARE: invalid artifact identity extent')
        written = C.c_size_t()
        code = self.lib.sr_prepare_artifact_patch(batch, len(batch), base[1], len(base[1]),
            prefix[0], prefix[1], current_identity, previous_identity,
            buffer, len(buffer), C.byref(written))
        if code == 4:
            return None
        _check(code)
        return C.string_at(buffer, written.value)


@dataclass(frozen=True, slots=True, init=False, eq=False, repr=False)
class NativeIntercepts(Sequence):
    """Validated immutable rows. Constructed only after native admission.

    Packed bytes keep O(1) ordinal access without allocating Python objects for
    the whole table. The index remains pinned for role membership and lifetime.
    """
    _data: bytes
    _index: NativeInterceptIndex
    _sentinels: tuple[int, ...]
    svc_sites: Mapping
    roles: _Roles

    def __init__(self):
        raise TypeError('use NativeInterceptIndex.select')

    @classmethod
    def _validated(cls, data, index, changes, specials):
        result = object.__new__(cls)
        fields = dict(
            _data=data,
            _index=index,
            _sentinels=tuple(r.guest_address & ~1 for r in specials if r.intercept_kind == 4),
            svc_sites=MappingProxyType({r.guest_address & ~1: r for r in specials
                                       if r.intercept_kind == 3}),
            roles=_Roles(index.role_counts, MappingProxyType(changes)),
        )
        for name, value in fields.items():
            object.__setattr__(result, name, value)
        return result

    def __repr__(self) -> str:
        return f'NativeIntercepts(count={len(self)})'

    @property
    def encoded(self) -> bytes:
        return self._data

    def __len__(self) -> int:
        return len(self._data) // _ROW.size

    def __getitem__(self, index):
        from .sr_verify_fn import SrFunctionIntercept
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        return SrFunctionIntercept(*_ROW.unpack_from(self._data, index * _ROW.size))

    def validate_sentinel(self, address: int) -> None:
        if self._sentinels != (address & ~1,):
            raise InputError('SR_FUNCTION_BATCH: return sentinel intercept is missing')


@dataclass(frozen=True, slots=True)
class _Roles:
    counts: Mapping
    changes: Mapping

    def __contains__(self, role) -> bool:
        return self.counts.get(role, 0) + self.changes.get(role, 0) > 0
