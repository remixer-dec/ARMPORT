"""SR-D4 struct/handle marshalling plan and focused Linux gate.

The accepted SR-D2 plan remains immutable.  D4 is an overlay bound to that
plan: it promotes the statically declared marshal cohort and the small set of
direct entries whose *return* is an opaque handle.  Keeping this as a separate
artifact preserves the D2 cache identity while making D4 coverage auditable.
"""

from __future__ import annotations

import copy
import os
import shutil
import subprocess
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, stable_digest, write_json
from .sr_boundary import PROTOTYPES, load_boundary_ledger, _parameter_class, _return_class
from .sr_atomic_abi import LEGACY_ATOMICS
from .sr_cxx_abi import CXX_ALLOCATIONS
from .sr_libc_abi import DIRECTORY_LIBC, NATIVE_LIBC_CONTRACTS, STDIO_OWNED, ZLIB_CONTRACTS, ZLIB_STREAMS, ZLIB_GZIP
from .sr_gl_abi import GL_OWNED_POINTERS
from .sr_thunkgen import _direct_c, _gl_preserves_errno, _guest_slot, load_thunk_plan, marshal_overlay_assembly


SR_MARSHAL_PLAN_SCHEMA: Final = "armport_sr_marshal_plan_v1"
SR_MARSHAL_PLAN_VERSION: Final = 1

# These are ABI layout families, not C typedef aliases.  Each has one declared
# adapter and one logical-object comparison domain.  Opaque native objects are
# deliberately absent: they cross the guest boundary only as typed handles.
_LAYOUT_FAMILIES: Final[dict[str, dict[str, Any]]] = {
    "ANativeActivity32": {"source_size": 40, "target_size": 80,
                           "adapter": "activity"},
    "ANativeActivityCallbacks32": {"source_size": 64, "target_size": 128,
                                    "adapter": "activity_callbacks"},
    "addrinfo32": {"source_size": 32, "target_size": 48,
                   "adapter": "addrinfo"},
    "fd_set32": {"source_size": 128, "target_size": 128,
                 "adapter": "byte_copy"},
    "hostent32": {"source_size": 20, "target_size": 32,
                  "adapter": "thread_static_netdb"},
    "iovec32": {"source_size": 8, "target_size": 16,
                "adapter": "iovec"},
    "mbstate32": {"source_size": 4, "target_size": 8,
                  "adapter": "mbstate"},
    "msghdr32": {"source_size": 28, "target_size": 56,
                 "adapter": "msghdr"},
    "passwd32": {"source_size": 24, "target_size": 48,
                 "adapter": "thread_static_netdb"},
    "pollfd32": {"source_size": 8, "target_size": 8,
                 "adapter": "byte_copy"},
    "pthread32": {"source_size": 4, "target_size": 8,
                  "adapter": "side_table"},
    "sem32": {"source_size": 4, "target_size": 8,
              "adapter": "side_table"},
    "sockaddr32": {"source_size": 1, "target_size": 1,
                   "adapter": "bounded_byte_copy"},
    "stat32": {"source_size": 104, "target_size": 128,
               "adapter": "stat"},
    "timespec32": {"source_size": 8, "target_size": 16,
                   "adapter": "timespec"},
    "timeval32": {"source_size": 8, "target_size": 16,
                  "adapter": "timeval"},
    "timezone32": {"source_size": 8, "target_size": 8,
                   "adapter": "timezone"},
    "tm32": {"source_size": 44, "target_size": 56,
             "adapter": "tm"},
    "utimbuf32": {"source_size": 8, "target_size": 16,
                  "adapter": "utimbuf"},
}

# Pure output structs filled only on success (return 0).
_OUT_ON_SUCCESS: Final = frozenset((symbol, "stat32") for symbol in
                                   ("stat", "fstat", "lstat", "fstatat", "stat64", "fstat64",
                                    "lstat64", "fstatat64"))

_EXPLICIT_HANDLE_FAMILIES: Final = frozenset({
    "AAssetManager", "AConfiguration", "AInputEvent", "AInputQueue",
    "ALooper", "ANativeActivity", "ANativeWindow", "AStorageManager",
    "EGLConfig", "EGLContext", "EGLDisplay", "EGLNativeDisplayType",
    "EGLNativeWindowType", "EGLSurface", "FILE", "JNIEnv", "JavaVM",
    "jclass", "jfieldID", "jmethodID", "jobject", "jstring",
})


def _layout_families_for_symbols(symbols):
    families = dict(_LAYOUT_FAMILIES)
    if set(symbols) & {'vfprintf', 'vfscanf', '__svfscanf'}:
        families['va_list32'] = {'source_size': 4, 'target_size': 32,
                                 'adapter': 'typed_variadic_arguments'}
    if set(symbols) & ZLIB_STREAMS:
        families['z_stream32'] = {'source_size': 56, 'target_size': 112,
                                  'adapter': 'owned_zlib_stream'}
    return families

def _handle_families_for_symbols(symbols):
    return (_EXPLICIT_HANDLE_FAMILIES | ({'DIR'} if set(symbols) & DIRECTORY_LIBC else set()) |
            ({'gzFile'} if set(symbols) & ZLIB_GZIP else set()))

_JNI_FUNCTIONS: Final = (
    # Exact shipped-code census: fmodProcess loads slot 230 (ARM32 offset
    # 0x398).  The lifecycle entries are required to construct a usable guest
    # JavaVM for ANativeActivity and to mirror JNI reference lifetimes.
    {"name": "GetDirectBufferAddress", "slot": 230,
     "adapter": "direct_buffer_copy_in_out"},
    {"name": "NewGlobalRef", "slot": 21, "adapter": "global_handle"},
    {"name": "DeleteGlobalRef", "slot": 22, "adapter": "global_handle"},
    {"name": "DeleteLocalRef", "slot": 23, "adapter": "local_handle"},
    {"name": "NewLocalRef", "slot": 25, "adapter": "local_handle"},
)

_HANDLE_ENUM: Final = {
    "AAssetManager": "SR_HANDLE_AASSET_MANAGER",
    "AConfiguration": "SR_HANDLE_ACONFIGURATION",
    "AInputEvent": "SR_HANDLE_AINPUT_EVENT",
    "AInputQueue": "SR_HANDLE_AINPUT_QUEUE",
    "ALooper": "SR_HANDLE_ALOOPER",
    "ANativeActivity": "SR_HANDLE_ANATIVE_ACTIVITY",
    "ANativeWindow": "SR_HANDLE_ANATIVE_WINDOW",
    "AStorageManager": "SR_HANDLE_ASTORAGE_MANAGER",
    "EGLConfig": "SR_HANDLE_EGL_CONFIG",
    "EGLContext": "SR_HANDLE_EGL_CONTEXT",
    "EGLDisplay": "SR_HANDLE_EGL_DISPLAY",
    "EGLNativeDisplayType": "SR_HANDLE_EGL_NATIVE_DISPLAY",
    "EGLNativeWindowType": "SR_HANDLE_ANATIVE_WINDOW",
    "EGLSurface": "SR_HANDLE_EGL_SURFACE",
    "FILE": "SR_HANDLE_FILE",
}

_DIRECT_STRUCT_FAMILIES: Final = frozenset({
    "fd_set32", "pollfd32", "sockaddr32", "timezone32",
})

_RETURNED_STRING_SYMBOLS: Final = frozenset({"AStorageManager_getMountedObbPath"})

# Direct imports whose native result is libc heap, static or TLS storage
# outside the guest window. The runtime returns a guest copy with the
# lifetime the contract promises (guest heap, interned, or per-thread).
# strdup and POSIX basename are computed by the runtime itself (no native
# call); the others call the importer's live GOT target and copy its result.
_LOCAL_HOST_RESULTS: Final = frozenset({"basename", "strdup"})
_HOST_OWNED_RESULTS: Final = {
    "basename": ("SR_MARSHAL_OP_BASENAME", ["gptr(in,nul_terminated)"]),
    "getenv": ("SR_MARSHAL_OP_GETENV", ["gptr(in,nul_terminated)"]),
    "inet_ntoa": ("SR_MARSHAL_OP_INET_NTOA", ["int32"]),
    "realpath": ("SR_MARSHAL_OP_REALPATH",
                 ["gptr(in,nul_terminated)", "gptr(inout,nul_terminated)"]),
    "setlocale": ("SR_MARSHAL_OP_SETLOCALE", ["int32", "gptr(in,nul_terminated)"]),
    "strdup": ("SR_MARSHAL_OP_STRDUP", ["gptr(in,nul_terminated)"]),
}
# Direct pointer results that always address one of the guest arguments (or
# the guest string a previous strtok call retained) and so stay in the window.
_ARGUMENT_RESULTS: Final = frozenset({
    "memchr", "memcpy", "memmem", "memmove", "memrchr", "memset", "strcat",
    "strchr", "strcpy", "strncat", "strncpy", "strrchr", "strstr", "strtok",
    "strtok_r", "wmemchr", "wmemcpy", "wmemmove", "wmemset",
})

_CALLBACK_KIND: Final = {
    "AInputQueue_attachLooper": "SR_CALLBACK_ALOOPER",
    "ALooper_addFd": "SR_CALLBACK_ALOOPER",
    "AStorageManager_mountObb": "SR_CALLBACK_STORAGE",
    "AStorageManager_unmountObb": "SR_CALLBACK_STORAGE",
    "qsort": "SR_CALLBACK_QSORT",
}

_RELEASED_HANDLES: Final = {
    "AConfiguration_delete": (0, "SR_HANDLE_ACONFIGURATION", "1"),
    "AInputQueue_finishEvent": (1, "SR_HANDLE_AINPUT_EVENT", "1"),
    "AStorageManager_delete": (0, "SR_HANDLE_ASTORAGE_MANAGER", "1"),
    "eglDestroyContext": (1, "SR_HANDLE_EGL_CONTEXT", "host_result != 0"),
    "eglDestroySurface": (1, "SR_HANDLE_EGL_SURFACE", "host_result != 0"),
    "eglTerminate": (0, "SR_HANDLE_EGL_DISPLAY", "host_result != 0"),
    "fclose": (0, "SR_HANDLE_FILE", "host_result == 0"),
}

_SPECIAL_OPERATIONS: Final = {
    "accept": "SR_MARSHAL_OP_ACCEPT",
    "bind": "SR_MARSHAL_OP_BIND",
    "clock_gettime": "SR_MARSHAL_OP_CLOCK_GETTIME",
    "connect": "SR_MARSHAL_OP_CONNECT",
    "eglGetConfigs": "SR_MARSHAL_OP_EGL_GET_CONFIGS",
    "glShaderSource": "SR_MARSHAL_OP_GL_SHADER_SOURCE",
    "fgets": "SR_MARSHAL_OP_FGETS",
    "fread": "SR_MARSHAL_OP_FREAD",
    "fwrite": "SR_MARSHAL_OP_FWRITE",
    "gettimeofday": "SR_MARSHAL_OP_GETTIMEOFDAY",
    "freeaddrinfo": "SR_MARSHAL_OP_FREEADDRINFO",
    "getaddrinfo": "SR_MARSHAL_OP_GETADDRINFO",
    "gethostbyaddr": "SR_MARSHAL_OP_GETHOSTBYADDR",
    "gethostbyname": "SR_MARSHAL_OP_GETHOSTBYNAME",
    "getpeername": "SR_MARSHAL_OP_GETPEERNAME",
    "getpwuid": "SR_MARSHAL_OP_GETPWUID",
    "getsockname": "SR_MARSHAL_OP_GETSOCKNAME",
    "mbrtowc": "SR_MARSHAL_OP_MBRTOWC",
    "gmtime_r": "SR_MARSHAL_OP_GMTIME_R",
    "pthread_attr_destroy": "SR_MARSHAL_OP_PTHREAD_ATTR_DESTROY",
    "pthread_attr_init": "SR_MARSHAL_OP_PTHREAD_ATTR_INIT",
    "pthread_attr_setdetachstate": "SR_MARSHAL_OP_PTHREAD_ATTR_SETDETACHSTATE",
    "pthread_attr_setstacksize": "SR_MARSHAL_OP_PTHREAD_ATTR_SETSTACKSIZE",
    "pthread_cond_broadcast": "SR_MARSHAL_OP_PTHREAD_COND_BROADCAST",
    "pthread_cond_destroy": "SR_MARSHAL_OP_PTHREAD_COND_DESTROY",
    "pthread_cond_init": "SR_MARSHAL_OP_PTHREAD_COND_INIT",
    "pthread_cond_signal": "SR_MARSHAL_OP_PTHREAD_COND_SIGNAL",
    "pthread_cond_timedwait": "SR_MARSHAL_OP_PTHREAD_COND_TIMEDWAIT",
    "pthread_cond_wait": "SR_MARSHAL_OP_PTHREAD_COND_WAIT",
    "pthread_getspecific": "SR_MARSHAL_OP_PTHREAD_GETSPECIFIC",
    "pthread_join": "SR_MARSHAL_OP_PTHREAD_JOIN",
    "pthread_key_create": "SR_MARSHAL_OP_PTHREAD_KEY_CREATE",
    "pthread_key_delete": "SR_MARSHAL_OP_PTHREAD_KEY_DELETE",
    "pthread_kill": "SR_MARSHAL_OP_PTHREAD_KILL",
    "pthread_mutex_destroy": "SR_MARSHAL_OP_PTHREAD_MUTEX_DESTROY",
    "pthread_mutex_init": "SR_MARSHAL_OP_PTHREAD_MUTEX_INIT",
    "pthread_mutex_lock": "SR_MARSHAL_OP_PTHREAD_MUTEX_LOCK",
    "pthread_mutex_trylock": "SR_MARSHAL_OP_PTHREAD_MUTEX_TRYLOCK",
    "pthread_mutex_unlock": "SR_MARSHAL_OP_PTHREAD_MUTEX_UNLOCK",
    "pthread_mutexattr_init": "SR_MARSHAL_OP_PTHREAD_MUTEXATTR_INIT",
    "pthread_mutexattr_settype": "SR_MARSHAL_OP_PTHREAD_MUTEXATTR_SETTYPE",
    "pthread_once": "SR_MARSHAL_OP_PTHREAD_ONCE",
    "pthread_setspecific": "SR_MARSHAL_OP_PTHREAD_SETSPECIFIC",
    "pthread_self": "SR_MARSHAL_OP_PTHREAD_SELF",
    "poll": "SR_MARSHAL_OP_POLL",
    "qsort": "SR_MARSHAL_OP_QSORT",
    "recvmsg": "SR_MARSHAL_OP_RECVMSG",
    "select": "SR_MARSHAL_OP_SELECT",
    "sem_destroy": "SR_MARSHAL_OP_SEM_DESTROY",
    "sem_init": "SR_MARSHAL_OP_SEM_INIT",
    "sem_post": "SR_MARSHAL_OP_SEM_POST",
    "sem_wait": "SR_MARSHAL_OP_SEM_WAIT",
    "sendmsg": "SR_MARSHAL_OP_SENDMSG",
    "setvbuf": "SR_MARSHAL_OP_SETVBUF",
    "strftime": "SR_MARSHAL_OP_STRFTIME",
    "writev": "SR_MARSHAL_OP_WRITEV",
    "lseek": "SR_MARSHAL_OP_LSEEK",
    "strtol": "SR_MARSHAL_OP_STRTOL",
    "strtoul": "SR_MARSHAL_OP_STRTOUL",
    "time": "SR_MARSHAL_OP_TIME",
    "wcrtomb": "SR_MARSHAL_OP_WCRTOMB",
    "wcsftime": "SR_MARSHAL_OP_WCSFTIME",
    **{s: 'SR_MARSHAL_OP_'+c.operation for s, c in NATIVE_LIBC_CONTRACTS.items()},
    **{symbol: value[0] for symbol, value in _HOST_OWNED_RESULTS.items()
       if symbol not in _LOCAL_HOST_RESULTS},
}


def _check_libc_entry(entry: Mapping[str, Any]) -> None:
    symbol = str(entry['symbol'])
    contract, prototype = NATIVE_LIBC_CONTRACTS[symbol], PROTOTYPES[symbol]
    classes = [_parameter_class(symbol, i, t, f'p{i}') for i, t in enumerate(contract.parameters)]
    if (prototype.proof != contract.proof or prototype.header != contract.header or prototype.return_type != contract.result
            or tuple(t for t, _ in prototype.parameters) != contract.parameters or prototype.variadic
            or entry.get('prototype') != prototype.declaration(symbol)
            or entry.get('prototype_header') != contract.header
            or entry.get('prototype_proof') != contract.proof
            or entry.get('boundary_class') != 'HLE_MARSHAL'
            or entry.get('errno') != contract.errno
            or entry.get('return_class') != _return_class(contract.result)
            or [p.get('class') for p in entry.get('parameters', ())] != classes):
        raise InputError('SR_D4_LIBC: native libc ABI differs: '+symbol)

# Runtime implementations of ARM-only libc symbols. These have no native
# AArch64 GOT edge, unlike the caller-scoped host adapters above.
_LOCAL_OPERATIONS: Final = {
    **{symbol: value[0] for symbol, value in LEGACY_ATOMICS.items()},
    **{symbol: 'SR_MARSHAL_OP_'+value[0] for symbol, value in CXX_ALLOCATIONS.items()},
    **{symbol: _HOST_OWNED_RESULTS[symbol][0] for symbol in _LOCAL_HOST_RESULTS},
}


def _check_cxx_allocation_entry(entry: Mapping[str, Any]) -> None:
    symbol = str(entry['symbol'])
    _, result, types = CXX_ALLOCATIONS[symbol]
    prototype = PROTOTYPES[symbol]
    classes = [_parameter_class(symbol, i, t, f'p{i}') for i, t in enumerate(types)]
    if (prototype.header != 'new' or prototype.return_type != result or prototype.variadic
            or prototype.proof != 'bionic_definition'
            or tuple(t for t, _ in prototype.parameters) != types
            or entry.get('prototype') != prototype.declaration(symbol)
            or entry.get('prototype_header') != 'new'
            or entry.get('prototype_proof') != prototype.proof
            or entry.get('boundary_class') != 'HLE_MARSHAL'
            or entry.get('errno') != 'preserve'
            or entry.get('return_class') != _return_class(result)
            or [p.get('class') for p in entry.get('parameters', ())] != classes):
        raise InputError('SR_D4_CXX_ALLOCATION: Android system allocation ABI differs: '+symbol)


def _check_atomic_entry(entry: Mapping[str, Any]) -> None:
    symbol = str(entry["symbol"])
    _, types = LEGACY_ATOMICS[symbol]
    prototype = PROTOTYPES[symbol]
    classes = ["gptr(inout,prototype_object)" if "*" in kind else "int32" for kind in types]
    if (prototype.header != "sys/atomics.h" or prototype.return_type != "int" or prototype.variadic
            or prototype.proof != "guest_assignment" or entry.get("prototype_proof") != prototype.proof
            or tuple(t for t, _ in prototype.parameters) != types
            or entry.get("prototype_header") != prototype.header
            or entry.get("prototype") != prototype.declaration(symbol)
            or entry.get("boundary_class") != "HLE_MARSHAL" or entry.get("errno") != "preserve"
            or entry.get("return_class") != "int32"
            or [p.get("class") for p in entry.get("parameters", ())] != classes):
        raise InputError("SR_D4_ATOMIC: legacy word ABI differs: " + symbol)

# Direct imports whose LP64 result cannot be truncated to the LP32 answer:
# they run through the D3 width helpers.  lrintf is exempt because C leaves
# an out-of-range result unspecified.
_WIDTH_RESULT_OPERATIONS: Final = frozenset({"lseek", "strtol", "strtoul", "time"})
_DIRECT_RUNTIME_OPERATIONS: Final = frozenset({"pthread_self"})
_WIDTH_RESULT_EXEMPT: Final = frozenset({"lrintf"})
_LP64_RESULT_TYPES: Final = frozenset({"long", "off_t", "time_t", "clock_t", "intptr_t"})

_GUEST_POINTER_MINIMUM: Final = {
    ("AConfiguration_getCountry", 1): 2,
    ("AConfiguration_getLanguage", 1): 2,
}

# ES 2.0 sections 2.9.1/2.9.2: these pointers become byte offsets when
# their respective buffer is bound. Query the calling context, never a
# process-wide shadow binding (contexts and VAOs can change independently).
_GL_BUFFER_POINTERS: Final = {
    "glVertexAttribPointer": (5, 0x8894),
    "glDrawElements": (3, 0x8895),
}

_MARSHAL_NATIVE_SOURCES: Final = (
    "sr_marshal_activity.c", "sr_marshal_bridge.c", "sr_marshal_handle.c",
    "sr_marshal_jni.c", "sr_marshal_wide.c", "sr_marshal_file.c", "sr_marshal_gl.c",
)

_GL_OWNED_OPERATIONS = {
    "glGetString": "SR_MARSHAL_OP_GL_GET_STRING",
    "glMapBufferOES": "SR_MARSHAL_OP_GL_MAP_BUFFER_OES",
    "glUnmapBufferOES": "SR_MARSHAL_OP_GL_UNMAP_BUFFER_OES",
    "glGetBufferPointervOES": "SR_MARSHAL_OP_GL_GET_BUFFER_POINTER_OES",
}
_GL_MAPPING_SYMBOLS = GL_OWNED_POINTERS.keys() - {"glGetString"}
_GL_LIFETIME_OPERATIONS = {
    "glBufferData": "SR_MARSHAL_OP_GL_BUFFER_DATA",
    "glDeleteBuffers": "SR_MARSHAL_OP_GL_DELETE_BUFFERS",
}
_GL_SHADOW_OPERATIONS = {
    "glBufferData": "SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED",
    "glBufferSubData": "SR_MARSHAL_OP_GL_BUFFER_SUB_DATA",
}
_GL_CONTEXT_LIFETIMES = frozenset({
    "eglCreateContext", "eglDestroyContext", "eglMakeCurrent", "eglTerminate",
})
_GL_LIFETIME_SIGNATURES = {
    "glBufferData": ("GLES2/gl2.h", "void", ("GLenum", "GLsizeiptr", "const void *", "GLenum"),
                     ("int32", "int32", "gptr(in,prototype_object)", "int32"), "void"),
    "glBufferSubData": ("GLES2/gl2.h", "void", ("GLenum", "GLintptr", "GLsizeiptr", "const void *"),
                        ("int32", "int32", "int32", "gptr(in,prototype_object)"), "void"),
    "glDeleteBuffers": ("GLES2/gl2.h", "void", ("GLsizei", "const GLuint *"),
                        ("int32", "gptr(in,prototype_object)"), "void"),
    "eglCreateContext": ("EGL/egl.h", "EGLContext", ("EGLDisplay", "EGLConfig", "EGLContext", "const EGLint *"),
                         ("handle(EGLDisplay)", "handle(EGLConfig)", "handle(EGLContext)",
                          "gptr(in,prototype_object)"), "handle(EGLContext)"),
    "eglDestroyContext": ("EGL/egl.h", "EGLBoolean", ("EGLDisplay", "EGLContext"),
                          ("handle(EGLDisplay)", "handle(EGLContext)"), "int32"),
    "eglMakeCurrent": ("EGL/egl.h", "EGLBoolean", ("EGLDisplay", "EGLSurface", "EGLSurface", "EGLContext"),
                       ("handle(EGLDisplay)", "handle(EGLSurface)", "handle(EGLSurface)", "handle(EGLContext)"), "int32"),
    "eglTerminate": ("EGL/egl.h", "EGLBoolean", ("EGLDisplay",), ("handle(EGLDisplay)",), "int32"),
}


def _check_gl_lifetime_entry(entry: Mapping[str, Any]) -> None:
    symbol = str(entry["symbol"])
    header, result, types, classes, returned = _GL_LIFETIME_SIGNATURES[symbol]
    prototype = PROTOTYPES[symbol]
    boundary = "HLE_MARSHAL" if symbol in _GL_CONTEXT_LIFETIMES else "HLE_DIRECT"
    if (prototype.header != header or prototype.return_type != result or prototype.variadic
            or tuple(t for t, _ in prototype.parameters) != types
            or entry.get("prototype") != prototype.declaration(symbol)
            or entry.get("prototype_header") != header
            or entry.get("boundary_class") != boundary or entry.get("errno") != "preserve"
            or entry.get("return_class") != returned
            or tuple(p.get("class") for p in entry.get("parameters", ())) != classes):
        raise InputError("SR_D4_GL_OWNED: buffer-lifetime ABI differs: " + symbol)


def _check_gl_owned_entry(entry: Mapping[str, Any]) -> None:
    symbol = str(entry["symbol"])
    header, result, arguments = GL_OWNED_POINTERS[symbol]
    prototype = PROTOTYPES[symbol]
    returned = ("gptr(out,returned_object)" if "*" in result else
                "void" if result == "void" else "int32")
    expected = ["gptr(inout,prototype_object)" if "*" in kind else "int32"
                for kind in arguments]
    if (prototype.header != header or prototype.return_type != result or prototype.variadic
            or tuple(t for t, _ in prototype.parameters) != arguments
            or entry.get("prototype_header") != header
            or entry.get("prototype") != prototype.declaration(symbol)
            or entry.get("boundary_class") != "HLE_MARSHAL"
            or entry.get("return_class") != returned or entry.get("errno") != "preserve"
            or [p.get("class") for p in entry.get("parameters", ())] != expected):
        raise InputError("SR_D4_GL_OWNED: owned-pointer ABI differs: " + symbol)


def _class_family(value: str) -> tuple[str, str] | None:
    for prefix, kind in (("handle(", "handle"), ("struct(", "layout"),
                         ("gfnptr(", "callback")):
        if value.startswith(prefix) and value.endswith(")"):
            return kind, value[len(prefix):-1]
    return None


_GL_FRAMEBUFFER_CALLS: Final = frozenset({
    "glBindFramebuffer", "glFramebufferTexture2D", "glFramebufferRenderbuffer",
    "glBindRenderbuffer", "glRenderbufferStorage", "glTexImage2D",
    "glCompressedTexImage2D", "glBindTexture", "glActiveTexture",
    "glTexParameteri", "glGenerateMipmap", "eglMakeCurrent",
})
_GL_FRAMEBUFFER_PROBES: Final = frozenset({
    "glBindFramebuffer", "glFramebufferTexture2D", "glFramebufferRenderbuffer",
    "glRenderbufferStorage", "glTexImage2D", "glCompressedTexImage2D",
    "glGenerateMipmap",
})


def _is_d4_entry(entry: Mapping[str, Any], *, pointer_slots: bool = False,
                 error_strings: bool = False, shader_sources: bool = False,
                 gl_buffer_offsets: bool = False, framebuffer_trace: bool = False,
                 gl_owned_pointers: bool = False, gl_buffer_shadows: bool = False,
                 host_results: bool = False) -> bool:
    if entry.get("kind") != "import":
        return False
    if entry.get('symbol') in CXX_ALLOCATIONS:
        # Existing guest definitions retain ownership (and the guest ABI).
        # The local allocator is only the unresolved platform fallback.
        if entry.get('boundary_class') == 'G2G':
            return False
        _check_cxx_allocation_entry(entry)
        return True
    if entry.get('symbol') in NATIVE_LIBC_CONTRACTS:
        _check_libc_entry(entry)
        return True
    if entry.get("symbol") in LEGACY_ATOMICS:
        _check_atomic_entry(entry)
        return True
    if entry.get("symbol") in GL_OWNED_POINTERS:
        _check_gl_owned_entry(entry)
        return True
    if ((gl_owned_pointers and entry.get("symbol") in _GL_LIFETIME_SIGNATURES
         and entry.get("symbol") != "glBufferSubData") or
            (gl_buffer_shadows and entry.get("symbol") == "glBufferSubData")):
        _check_gl_lifetime_entry(entry)
        return True
    # D1 classified by parameters.  D4 overlays direct calls whose only
    # boundary object is an opaque return handle (fopen, prepare, constructors,
    # and the thread-static netdb accessors).
    returned = str(entry.get("return_class", ""))
    if framebuffer_trace and entry.get("symbol") in _GL_FRAMEBUFFER_CALLS:
        symbol = str(entry["symbol"])
        prototype = PROTOTYPES.get(symbol)
        expected = (["handle(EGLDisplay)", "handle(EGLSurface)", "handle(EGLSurface)",
                     "handle(EGLContext)"] if symbol == "eglMakeCurrent" else
                    ["gptr(in,prototype_object)" if "*" in t else "int32"
                     for t, _ in prototype.parameters] if prototype else [])
        if (prototype is None or entry.get("prototype") != prototype.declaration(symbol)
                or returned != ("int32" if symbol == "eglMakeCurrent" else "void")
                or [p.get("class") for p in entry.get("parameters", ())] != expected):
            raise InputError("SR_D4_FRAMEBUFFER: diagnostic ABI differs")
        return True
    if gl_buffer_offsets and entry.get("symbol") in _GL_BUFFER_POINTERS:
        symbol = str(entry["symbol"])
        index, _ = _GL_BUFFER_POINTERS[symbol]
        expected = ["int32"] * index + ["gptr(in,prototype_object)"]
        if (entry.get("boundary_class") != "HLE_DIRECT" or returned != "void" or
                entry.get("prototype") != PROTOTYPES[symbol].declaration(symbol) or
                [p.get("class") for p in entry.get("parameters", ())] != expected):
            raise InputError("SR_D4_GL_BUFFER: pointer/offset ABI differs")
        return True
    if entry.get("boundary_class") == "HLE_MARSHAL":
        return True
    if shader_sources and entry.get('symbol') == 'glShaderSource':
        if (entry.get('prototype') != 'void glShaderSource(GLuint p0, GLsizei p1, const GLchar *const * p2, const GLint * p3)' or
            [p.get('class') for p in entry.get('parameters', ())] !=
                ['int32','int32','gptr(in,prototype_object)','gptr(in,prototype_object)'] or returned != 'void'):
            raise InputError('SR_D4_SHADER_SOURCE: array ABI differs')
        return True
    if host_results and entry.get("boundary_class") == "HLE_DIRECT" and entry.get("symbol") in _HOST_OWNED_RESULTS:
        _, classes = _HOST_OWNED_RESULTS[str(entry["symbol"])]
        if ([p.get("class") for p in entry.get("parameters", ())] != classes
                or returned != "gptr(out,returned_object)"):
            raise InputError("SR_D4_HOST_RESULT: native result ABI differs: " + str(entry["symbol"]))
        return True
    if error_strings and entry.get("boundary_class") == "HLE_DIRECT" and entry.get("symbol") == "strerror":
        if [p.get("class") for p in entry.get("parameters", ())] != ["int32"] or not returned.startswith("gptr("):
            raise InputError("SR_D4_ERROR_STRING: strerror ABI differs")
        return True
    if pointer_slots and entry.get("boundary_class") == "HLE_DIRECT":
        prototype = PROTOTYPES.get(str(entry.get("symbol")))
        if prototype is not None and any(
            str(value["class"]).startswith(("gptr(out,", "gptr(inout,")) and
            _guest_slot(str(entry["symbol"]), c_type, str(value["class"])) == "pointer"
            for (c_type, _), value in zip(prototype.parameters, entry["parameters"], strict=True)
        ):
            return True
    if entry.get("boundary_class") == "HLE_DIRECT" and entry.get("symbol") in _WIDTH_RESULT_OPERATIONS | _DIRECT_RUNTIME_OPERATIONS:
        return True
    return entry.get("boundary_class") == "HLE_DIRECT" and returned.startswith("handle(")


def _check_direct_results(ledger: Mapping[str, Any]) -> None:
    """Fail closed on a direct import whose LP64 result would be truncated."""

    for entry in ledger.get("entries", ()):
        symbol = str(entry.get("symbol"))
        if entry.get('kind') == 'import' and symbol in NATIVE_LIBC_CONTRACTS:
            _check_libc_entry(entry)
        if (entry.get("kind") != "import" or entry.get("boundary_class") != "HLE_DIRECT"
                or symbol in _WIDTH_RESULT_OPERATIONS | _WIDTH_RESULT_EXEMPT):
            continue
        prototype = PROTOTYPES.get(symbol)
        if prototype is None or str(entry.get("return_class")) != "int32":
            continue
        if set(prototype.return_type.replace("*", " * ").split()) & _LP64_RESULT_TYPES:
            raise InputError(f"SR_D4_WIDTH_RESULT: {symbol} returns {prototype.return_type} "
                             "without an LP32 width adapter")


def _operation_route(symbol: str) -> str:
    if symbol in CXX_ALLOCATIONS:
        return 'guest_heap_owner'
    if symbol in LEGACY_ATOMICS:
        return "guest_atomic_word"
    if symbol.startswith(("pthread_", "sem_")) or symbol == "qsort":
        return "side_table_or_reverse"
    if symbol in {"clock_gettime", "gettimeofday", "gmtime_r", "select", "strftime",
                  *_WIDTH_RESULT_OPERATIONS}:
        return "width_adapter"
    if symbol in {"gethostbyaddr", "gethostbyname", "getpwuid"}:
        return "thread_static_result"
    if symbol in _HOST_OWNED_RESULTS:
        return "guest_copy_result"
    return "host_layout_adapter"


def _safe_name(value: str) -> str:
    result = "".join(character if character.isalnum() or character == "_" else "_"
                     for character in value)
    return result if not result[:1].isdigit() else f"_{result}"


def _argument_locations(classes: list[str]) -> list[tuple[str, int, int]]:
    core = 0
    stack = 0
    result = []
    for value in classes:
        words = 2 if value in {"int64_pair", "f64_softfp"} else 1
        if words == 2:
            core = (core + 1) & ~1
        if core + words <= 4:
            result.append(("core", core, words))
            core += words
        else:
            core = 4
            if words == 2:
                stack = (stack + 1) & ~1
            result.append(("stack", stack, words))
            stack += words
    return result


def _host_type(c_type: str, abi_class: str) -> str:
    normalized = " ".join(c_type.replace("*", " * ").split())
    if abi_class.startswith(("gptr(", "handle(", "struct(", "gfnptr(")):
        return "void *"
    if abi_class == "f32_softfp":
        return "float"
    if abi_class == "f64_softfp":
        return "double"
    if abi_class == "int64_pair":
        return "uint64_t"
    if abi_class == "void":
        return "void"
    if any(token in normalized for token in
           ("size_t", "ssize_t", "off_t", "time_t", "clock_t", "long")):
        return "uint64_t" if "unsigned" in normalized or "size_t" in normalized else "int64_t"
    return "uint32_t"


def _fetch(location: tuple[str, int, int]) -> tuple[str, str | None]:
    place, word, words = location
    low = f"f->core[{word}]" if place == "core" else f"sr_stack_word(f, {word})"
    if words == 1:
        return low, None
    high = f"f->core[{word + 1}]" if place == "core" else f"sr_stack_word(f, {word + 1})"
    return low, high


def _special_import_body(symbol: str, operation: str) -> str:
    # Keep the load in the importing DSO. Taking a cached dlsym address (or
    # loading the bridge owner's GOT) bypasses caller-scoped ByteHook chains.
    # Android-only service: a Linux kit must trap when no provider is loaded.
    # Keep the Android relocation strong and retain the live per-importer GOT.
    platform_declaration = (['#if !defined(__ANDROID__)',
        '__asm__(".weak __system_property_get");', '#endif']
        if symbol == '__system_property_get' else
        ([f'__asm__(".weak {symbol}");'] if symbol in {'bsd_signal', '__svfscanf'} or symbol in STDIO_OWNED or symbol in ZLIB_CONTRACTS else []))
    return '\n'.join([*platform_declaration,
        '__attribute__((visibility("hidden")))',
        f'void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{',
        '  void *target;',
        f'  __asm__ volatile ("adrp %0, :got:{symbol}\\n\\t"',
        f'                    "ldr %0, [%0, :got_lo12:{symbol}]"',
        '                    : "=&r" (target) : : "memory");',
        f'  sr_rt_marshal_dispatch_import(f, {operation}, target);',
        '}', '',
    ])


def refresh_special_import_calls(kit: Path) -> int:
    """Upgrade canonical generated bodies without regenerating frozen thunks.

    The immutable D2/D4 plans and translated objects retain their identities.
    Unknown bodies reject instead of being treated as an already upgraded kit.
    """
    plan = load_marshal_plan(kit / 'marshal-plan.json')
    special_operations = {**_SPECIAL_OPERATIONS,
        **({**_GL_OWNED_OPERATIONS, **_GL_LIFETIME_OPERATIONS} if 'gl_owned_pointers' in plan else {}),
        **(_GL_SHADOW_OPERATIONS if 'gl_buffer_shadows' in plan else {})}
    by_image: dict[str, set[str]] = {}
    for row in plan['slots']:
        if row['symbol'] in special_operations:
            by_image.setdefault(row['image'], set()).add(row['symbol'])
    edits = []
    for image, symbols in sorted(by_image.items()):
        path = kit / 'libraries' / _safe_name(image) / 'sr_marshal_calls.c'
        source = path.read_text()
        for symbol in sorted(symbols):
            operation = special_operations[symbol]
            old = ('__attribute__((visibility("hidden")))\n'
                   f'void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{\n'
                   f'  sr_rt_marshal_dispatch(f, {operation});\n}}\n')
            new = _special_import_body(symbol, operation)
            if source.count(new) == 1:
                continue
            if source.count(old) != 1:
                raise InputError('SR_D4_CALLER_IMPORT: unsupported generated body '+symbol)
            source = source.replace(old, new, 1)
        edits.append((path, source))
    for path, source in edits:
        path.write_text(source)
    return sum(map(len, by_image.values()))


def audit_special_import_slots(plan: Mapping[str, Any], libraries: Path) -> dict[str, int]:
    """Every special importer needs its own loader-patchable native slot."""
    by_image: dict[str, set[str]] = {}
    special_operations = {**_SPECIAL_OPERATIONS,
        **({**_GL_OWNED_OPERATIONS, **_GL_LIFETIME_OPERATIONS} if 'gl_owned_pointers' in plan else {}),
        **(_GL_SHADOW_OPERATIONS if 'gl_buffer_shadows' in plan else {})}
    for row in plan['slots']:
        if row['symbol'] in special_operations:
            by_image.setdefault(row['image'], set()).add(row['symbol'])
    count = 0
    for image, expected in sorted(by_image.items()):
        with (libraries/image).open('rb') as stream:
            elf = ELFFile(stream)
            if elf['e_machine'] != 'EM_AARCH64' or elf.elfclass != 64:
                raise InputError('SR_D4_CALLER_IMPORT: native architecture differs '+image)
            slots = set()
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA':
                    continue
                symbols = elf.get_section(section['sh_link'])
                for relocation in section.iter_relocations():
                    if relocation['r_info_type'] == 1025:  # R_AARCH64_GLOB_DAT
                        slots.add(symbols.get_symbol(relocation['r_info_sym']).name)
            missing = expected - slots
            imports = {s.name for s in elf.get_section_by_name('.dynsym').iter_symbols()
                       if s['st_shndx'] == 'SHN_UNDEF'}
            if missing or 'sr_rt_marshal_dispatch_import' not in imports:
                raise InputError('SR_D4_CALLER_IMPORT: missing live native routes '+image+
                                 (' '+','.join(sorted(missing)[:5]) if missing else ' bridge'))
            count += len(expected)
    return dict(importers=len(by_image), special_import_slots=count)


def _marshal_calls_c(image: str, entries: list[Mapping[str, Any]], *, error_strings: bool = False,
                       live_observations: bool = False, file_views: bool = False,
                       gl_buffer_offsets: bool = False, framebuffer_trace: bool = False,
                       gl_owned_pointers: bool = False, gl_buffer_shadows: bool = False) -> str:
    lines = [
        "/* Generated SR-D4 per-importer calls; object conversion is declared. */",
        '#include "sr_marshal.h"', "#include <errno.h>", "#include <limits.h>",
        "#include <stdint.h>", "#include <string.h>", "",
        "static __attribute__((unused)) uint32_t sr_stack_word(struct sr_marshal_frame *f, uint32_t word) {",
        "  uint64_t address = (uint64_t)f->guest_sp + 4u * word; uint32_t value = 0;",
        "  if (address > UINT32_MAX || !sr_rt_window_readable((uint32_t)address, 4))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "  memcpy(&value, f->window + (uint32_t)address, 4); return value;", "}", "",
    ]
    if live_observations:
        lines += ['#if defined(__ANDROID__)', '#include <android/log.h>', '#endif',
                  'extern void sr_rt_live_swap(uint32_t, uint32_t, int);', '']
    if framebuffer_trace and any(e['symbol'] in _GL_FRAMEBUFFER_CALLS for e in entries):
        lines += ['#if defined(__ANDROID__)', '#include <android/log.h>', '#endif',
                  '#if defined(__ANDROID__)',
                  f'#define SR_GL_CAPTURE_IMAGE "{image}"', '#include "sr_gl_capture.h"', '#endif',
                  '#if defined(__ANDROID__) || defined(SR_GL_DIAGNOSTIC_TEST)',
                  '#include <stdio.h>',
                  'static _Thread_local unsigned long long sr_gl_sequence;',
                  'extern uint32_t sr_gl_check_framebuffer(uint32_t) __asm__("glCheckFramebufferStatus");',
                  '#endif', '']
    if gl_buffer_offsets and any(e['symbol'] in _GL_BUFFER_POINTERS for e in entries):
        lines.append('extern void sr_gl_get_integerv(uint32_t, int32_t *) __asm__("glGetIntegerv");')
    for alias_index, entry in enumerate(entries):
        symbol = str(entry["symbol"])
        if symbol in CXX_ALLOCATIONS:
            _check_cxx_allocation_entry(entry)
            lines += ['__attribute__((visibility("hidden")))',
                      f'void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{',
                      f'  sr_rt_marshal_dispatch(f, {_LOCAL_OPERATIONS[symbol]});', '}', '']
            continue
        if symbol in _LOCAL_HOST_RESULTS:
            lines += ['__attribute__((visibility("hidden")))',
                      f'void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{',
                      f'  sr_rt_marshal_dispatch(f, {_LOCAL_OPERATIONS[symbol]});', '}', '']
            continue
        if symbol in NATIVE_LIBC_CONTRACTS:
            _check_libc_entry(entry)
        if symbol in LEGACY_ATOMICS:
            _check_atomic_entry(entry)
            lines += ['__attribute__((visibility("hidden")))',
                      f'void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{',
                      f'  sr_rt_marshal_dispatch(f, {_LOCAL_OPERATIONS[symbol]});', '}', '']
            continue
        if symbol in GL_OWNED_POINTERS:
            _check_gl_owned_entry(entry)
        if (gl_owned_pointers or gl_buffer_shadows) and symbol in _GL_LIFETIME_SIGNATURES:
            _check_gl_lifetime_entry(entry)
        prototype = PROTOTYPES.get(symbol)
        if prototype is None:
            raise InputError(f"SR_D4_PROTOTYPE: no prototype for {symbol}")
        special = ((_GL_SHADOW_OPERATIONS.get(symbol) if gl_buffer_shadows else None) or
                   _GL_OWNED_OPERATIONS.get(symbol) or
                   (_GL_LIFETIME_OPERATIONS.get(symbol) if gl_owned_pointers else None) or
                   _SPECIAL_OPERATIONS.get(symbol))
        if special is not None:
            lines.append(_special_import_body(symbol, special))
            continue
        classes = [str(item["class"]) for item in entry["parameters"]]
        locations = _argument_locations(classes)
        host_types = [_host_type(c_type, abi_class)
                      for (c_type, _), abi_class in zip(
                          prototype.parameters, classes, strict=True)]
        result_class = str(entry["return_class"])
        result_type = _host_type(prototype.return_type, result_class)
        alias = f"sr_marshal_import_{alias_index}"
        lines.append(f"extern {result_type} {alias}({', '.join(host_types) or 'void'}) __asm__(\"{symbol}\");")
        lines.append("__attribute__((visibility(\"hidden\")))")
        lines.append(f"void sr_marshal_hostcall_{_safe_name(symbol)}(struct sr_marshal_frame *f) {{")
        post: list[str] = []
        fetched: list[str] = []
        for index, ((c_type, _), abi_class, host_type, location) in enumerate(zip(
                prototype.parameters, classes, host_types, locations, strict=True)):
            low, high = _fetch(location)
            if high is not None:
                lines.append(f"  uint64_t bits_{index} = (uint64_t)({low}) | ((uint64_t)({high}) << 32);")
                fetched.append(f"bits_{index}")
                continue
            lines.append(f"  uint32_t guest_{index} = {low};")
            fetched.append(f"guest_{index}")
            if abi_class == "f32_softfp":
                lines.append(f"  float arg_{index}; memcpy(&arg_{index}, &guest_{index}, 4);")
            elif abi_class.startswith("gptr("):
                write = int(abi_class.startswith(("gptr(out,", "gptr(inout,")))
                string = int(abi_class.startswith("gptr(in,") and
                             "nul_terminated" in abi_class)
                normalized_type = " ".join(c_type.replace("*", " * ").split())
                slot = (_guest_slot(symbol, c_type, abi_class) if
                        abi_class.startswith(("gptr(out,", "gptr(inout,")) and
                        normalized_type.count("*") >= 2 else None)
                if gl_buffer_offsets and symbol in _GL_BUFFER_POINTERS and index == _GL_BUFFER_POINTERS[symbol][0]:
                    # Fetch/validate the complete guest call frame before any GL
                    # query. Offsets do not name guest memory and stay unsigned.
                    continue
                elif slot == "pointer":
                    # D1's legacy inout spelling includes output-only endptr and
                    # looper slots. strtok_r consumes saveptr only on continuation.
                    if symbol == "strtok_r":
                        read_input = "guest_0 == 0"
                    elif (symbol, index) in {("ALooper_pollAll", 3), ("strtod", 1),
                                             ("strtoll", 1), ("strtol", 1), ("strtoul", 1)}:
                        read_input = "0"
                    else:
                        read_input = str(int(abi_class.startswith("gptr(inout,")))
                    lines.append(f"  void *slot_{index} = sr_rt_marshal_pointer_slot_in(f, guest_{index}, {read_input});")
                    lines.append(f"  void *arg_{index} = guest_{index} ? &slot_{index} : 0;")
                    post.append(f"  if (!f->status) sr_rt_marshal_pointer_slot_out(f, guest_{index}, slot_{index});")
                elif symbol in {"eglCreateContext", "eglCreateWindowSurface"} and \
                        normalized_type == "const EGLint *":
                    lines.append(f"  void *arg_{index} = sr_rt_marshal_guest_i32_list(f, guest_{index}, 0x3038); ")
                elif (symbol, index) in _GUEST_POINTER_MINIMUM:
                    minimum = _GUEST_POINTER_MINIMUM[(symbol, index)]
                    lines.append(f"  void *arg_{index} = guest_{index} ? "
                                 f"sr_rt_marshal_guest_span(f, guest_{index}, {minimum}, {write}) : 0;")
                elif normalized_type not in {"void *", "const void *", "char *", "const char *"}:
                    lines.append(f"  void *arg_{index} = guest_{index} ? "
                                 f"sr_rt_marshal_guest_span(f, guest_{index}, 4, {write}) : 0;")
                else:
                    lines.append(f"  void *arg_{index} = sr_rt_marshal_guest_pointer(f, guest_{index}, {write}, {string});")
            elif abi_class.startswith("handle("):
                family = abi_class[len("handle("):-1]
                enum = _HANDLE_ENUM.get(family)
                if enum is None:
                    raise InputError(f"SR_D4_HANDLE: no native kind for {family}")
                # Two API parameters are output arrays/pointers rather than a
                # scalar handle despite their legacy D1 class spelling.
                if (symbol, index) == ("AInputQueue_getEvent", 1):
                    lines.append(f"  void *handle_out_{index} = 0; void *arg_{index} = &handle_out_{index};")
                    post.extend([
                        f"  if (!f->status && guest_{index} != 0) {{",
                        f"    uint32_t token_{index} = sr_rt_marshal_handle_create(f, handle_out_{index}, {enum}, SR_LIFETIME_BORROWED);",
                        f"    void *destination_{index} = sr_rt_marshal_guest_pointer(f, guest_{index}, 1, 0);",
                        f"    if (destination_{index} != 0) memcpy(destination_{index}, &token_{index}, 4);", "  }",
                    ])
                else:
                    if file_views and family == "FILE":
                        lines.append(f"  void *arg_{index} = sr_rt_marshal_file_resolve(f, guest_{index});")
                        if symbol != "fclose":
                            post.append(f"  if (!f->status) sr_rt_marshal_file_sync(f, guest_{index});")
                    else:
                        lines.append(f"  void *arg_{index} = sr_rt_marshal_handle_resolve(f, guest_{index}, {enum});")
            elif abi_class.startswith("struct("):
                family = abi_class[len("struct("):-1]
                if family in _DIRECT_STRUCT_FAMILIES:
                    write = int("const" not in c_type)
                    lines.append(f"  void *arg_{index} = sr_rt_marshal_guest_pointer(f, guest_{index}, {write}, 0);")
                elif (symbol, family) in _OUT_ON_SUCCESS:
                    # Bionic writes the buffer only when the call returns 0;
                    # its prior bytes are never read and stay untouched on failure.
                    size = int(_LAYOUT_FAMILIES[family]["target_size"])
                    lines.append(f"  uint8_t storage_{index}[{size}] = {{0}}; void *arg_{index} = guest_{index} ? storage_{index} : 0;")
                    post.append(f"  if (!f->status && guest_{index} && host_result == 0) (void)sr_rt_marshal_wide_out(f, \"{family}\", storage_{index}, sizeof(storage_{index}), guest_{index});")
                else:
                    size = int(_LAYOUT_FAMILIES[family]["target_size"])
                    lines.append(f"  uint8_t storage_{index}[{size}]; void *arg_{index} = guest_{index} ? storage_{index} : 0;")
                    lines.append(f"  if (guest_{index} && sr_rt_marshal_wide_in(f, \"{family}\", guest_{index}, storage_{index}, sizeof(storage_{index})) != 0) return;")
                    if "const" not in c_type:
                        post.append(f"  if (!f->status && guest_{index}) (void)sr_rt_marshal_wide_out(f, \"{family}\", storage_{index}, sizeof(storage_{index}), guest_{index});")
            elif abi_class.startswith("gfnptr("):
                kind = _CALLBACK_KIND.get(symbol)
                if kind is None:
                    # pthread key/once are routed by D3 side-table semantics;
                    # retaining a raw host callback is forbidden.
                    lines.append(f"  void *arg_{index} = 0; if (guest_{index}) f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;")
                else:
                    data_index = index + 1 if index + 1 < len(classes) and classes[index + 1].startswith("gptr(") else None
                    data_fetch = "0"
                    if data_index is not None:
                        data_low, _ = _fetch(locations[data_index])
                        data_fetch = data_low
                    lines.append(f"  void *arg_{index} = sr_rt_marshal_callback_bind(f, guest_{index}, {data_fetch}, {kind});")
            else:
                lines.append(f"  {host_type} arg_{index} = ({host_type})guest_{index};")
        # Materialize aligned two-word arguments after their fetch.
        for index, (abi_class, host_type, location) in enumerate(zip(classes, host_types, locations, strict=True)):
            if location[2] != 2:
                continue
            if abi_class == "f64_softfp":
                lines.append(f"  double arg_{index}; memcpy(&arg_{index}, &bits_{index}, 8);")
            else:
                lines.append(f"  {host_type} arg_{index} = ({host_type})bits_{index};")
        lines.append("  if (f->status) return;")
        if gl_buffer_offsets and symbol in _GL_BUFFER_POINTERS:
            index, binding = _GL_BUFFER_POINTERS[symbol]
            query = '' if live_observations else f'if (guest_{index}) '
            lines += [
                '  int32_t buffer_binding = 0;',
                f'  {query}sr_gl_get_integerv(0x{binding:04x}u, &buffer_binding);',
                f'  void *arg_{index} = guest_{index} == 0 ? 0 : buffer_binding ? (void *)(uintptr_t)guest_{index} :',
                f'      sr_rt_marshal_guest_pointer(f, guest_{index}, 0, 0);',
                '  if (f->status) return;',
            ]
        arguments = ", ".join(f"arg_{index}" for index in range(len(classes)))
        if result_type == "void":
            lines.append(f"  {alias}({arguments});")
        else:
            lines.append(f"  {result_type} host_result = {alias}({arguments});")
        context_post = None
        if gl_owned_pointers and symbol in _GL_CONTEXT_LIFETIMES:
            event_args = {
                "eglCreateContext": "arg_0, host_result, arg_2",
                "eglDestroyContext": "arg_0, arg_1, 0",
                "eglMakeCurrent": "arg_0, arg_3, 0",
                "eglTerminate": "arg_0, 0, 0",
            }[symbol]
            event = {"eglCreateContext": "CREATE", "eglDestroyContext": "DESTROY",
                     "eglMakeCurrent": "CURRENT", "eglTerminate": "TERMINATE"}[symbol]
            context_post = f"  if (host_result) sr_rt_marshal_gl_context(f, SR_GL_CONTEXT_{event}, {event_args});"
        sync_errno = not _gl_preserves_errno(entry)
        diagnostic_errno = framebuffer_trace and symbol in _GL_FRAMEBUFFER_CALLS
        if sync_errno or diagnostic_errno:
            if not sync_errno:
                lines.append('#if defined(__ANDROID__) || defined(SR_GL_DIAGNOSTIC_TEST)')
            lines.append("  int host_errno = sr_rt_capture_host_errno();")
            if not sync_errno:
                lines.append('#endif')
        if context_post is not None:
            lines.append(context_post)
        if framebuffer_trace and symbol in _GL_FRAMEBUFFER_CALLS:
            # A post-call diagnostic query never consumes the GL error queue.
            # Native scalar widths are reduced to their API's 32-bit bit pattern;
            # pointers stay full-width so the offline gate can check relocation.
            lines.append('#if defined(__ANDROID__) || defined(SR_GL_DIAGNOSTIC_TEST)')
            probe = symbol in _GL_FRAMEBUFFER_PROBES
            if probe:
                lines.append('  uint32_t check_status = sr_gl_check_framebuffer(0x8d40u);')
            guest_fmt = ','.join(['%08x'] * len(classes))
            host_fmt = ','.join(['%016llx'] * len(classes))
            fmt = (f'SR-GL call seq=%llu image={image} window=%016llx symbol={symbol} argc={len(classes)} '
                   f'guest={guest_fmt} host={host_fmt} result_kind={result_class} result=%08x '
                   'check_target=%08x check_status=%08x')
            values = ['++sr_gl_sequence', '(unsigned long long)(uintptr_t)f->window',
                      *[f'guest_{i}' for i in range(len(classes))],
                      *[f'(unsigned long long)(uintptr_t)arg_{i}' if c.startswith(('gptr(', 'handle('))
                        else f'(unsigned long long)(uint32_t)arg_{i}' for i, c in enumerate(classes)],
                      '(uint32_t)host_result' if result_type != 'void' else '0u',
                      '0x8d40u' if probe else '0u', 'check_status' if probe else '0u']
            lines += ['#if defined(__ANDROID__)',
                      f'  sr_gl_capture_record("{fmt}", {", ".join(values)});',
                      '#else', f'  printf("{fmt}\\n", {", ".join(values)});', '#endif',
                      '  errno = host_errno;', '#endif']
        if live_observations and gl_buffer_offsets and symbol in _GL_BUFFER_POINTERS:
            index, _ = _GL_BUFFER_POINTERS[symbol]
            lines += ['#if defined(__ANDROID__)', '  static _Thread_local unsigned observed_modes;',
                      '  unsigned mode_bit = buffer_binding ? 1u : 2u;',
                      '  if (!(observed_modes & mode_bit)) {', '    observed_modes |= mode_bit;',
                      f'    __android_log_print(ANDROID_LOG_INFO, "armport-sr", "{symbol} returned: buffer=%u guest-value=0x%08x mode=%s", (uint32_t)buffer_binding, guest_{index}, buffer_binding ? "offset" : "client");',
                      '  }', '#endif']
        if live_observations and symbol == "eglSwapBuffers":
            lines.append('  sr_rt_live_swap(guest_0, guest_1, host_result != 0);')
            lines += ['#if defined(__ANDROID__)', '  static _Thread_local int observed_swap;',
                      '  if (host_result && !observed_swap) {', '    observed_swap = 1;',
                      '    __android_log_print(ANDROID_LOG_INFO, "armport-sr", "eglSwapBuffers succeeded: display=0x%08x surface=0x%08x", guest_0, guest_1);',
                      '  }', '#endif']
        lines.extend(post)
        released = _RELEASED_HANDLES.get(symbol)
        if released is not None:
            index, enum, condition = released
            if file_views and enum == "SR_HANDLE_FILE":
                # fclose destroys the stream even when its flush fails.
                lines.append(f"  if (!f->status) (void)sr_rt_marshal_file_release(f, guest_{index});")
            else:
                lines.append(f"  if (!f->status && ({condition})) "
                             f"(void)sr_rt_marshal_handle_release(f, guest_{index}, {enum});")
        if result_class == "void":
            pass
        elif result_class == "f32_softfp":
            lines.append("  memcpy(&f->result[0], &host_result, 4); f->result[1] = 0;")
        elif result_class in {"f64_softfp", "int64_pair"}:
            lines.append("  uint64_t bits; memcpy(&bits, &host_result, 8);")
            lines.append("  f->result[0] = (uint32_t)bits; f->result[1] = (uint32_t)(bits >> 32);")
        elif result_class.startswith("handle("):
            family = result_class[len("handle("):-1]
            enum = _HANDLE_ENUM[family]
            lifetime = "SR_LIFETIME_OWNED" if symbol in {
                "AConfiguration_new", "AStorageManager_new", "eglCreateContext",
                "eglCreateWindowSurface", "fdopen", "fopen",
            } else "SR_LIFETIME_BORROWED"
            if file_views and family == "FILE":
                lines.append("  f->result[0] = sr_rt_marshal_file_create(f, host_result); f->result[1] = 0;")
            else:
                lines.append(f"  f->result[0] = sr_rt_marshal_handle_create(f, host_result, {enum}, {lifetime}); f->result[1] = 0;")
        elif result_class.startswith("gptr("):
            returned_string = int(symbol in _RETURNED_STRING_SYMBOLS)
            if error_strings and symbol == "strerror":
                lines.append("  f->result[0] = sr_rt_marshal_return_error_string(f, host_result); f->result[1] = 0;")
            else:
                lines.append(f"  f->result[0] = sr_rt_marshal_return_pointer(f, host_result, {returned_string}); f->result[1] = 0;")
        else:
            if result_type == "int64_t":
                lines.append("  if (host_result < INT32_MIN || host_result > INT32_MAX) { host_errno = EOVERFLOW; host_result = -1; }")
            elif result_type == "uint64_t":
                lines.append("  if (host_result > UINT32_MAX) { host_errno = EOVERFLOW; host_result = UINT32_MAX; }")
            lines.append("  f->result[0] = (uint32_t)host_result; f->result[1] = 0;")
        if sync_errno:
            lines.append("  if (!f->status) sr_rt_marshal_sync_errno(f, host_errno);")
        lines.append("}")
        lines.append("")
    lines.append(f"const char sr_marshal_importer_name[] __attribute__((visibility(\"hidden\"))) = \"{image}\";")
    return "\n".join(lines) + "\n"


def build_marshal_plan(ledger: Mapping[str, Any], thunk_plan: Mapping[str, Any], *,
                       pointer_slots: bool = False, error_strings: bool = False,
                       file_views: bool = False, shader_sources: bool = False,
                       gl_buffer_offsets: bool = False, framebuffer_trace: bool = False,
                       host_results: bool = False) -> dict[str, Any]:
    """Build the complete, deterministic D4 overlay without mutating D1/D2."""

    _check_direct_results(ledger)
    gl_owned_pointers = any(item.get("symbol") in GL_OWNED_POINTERS
                            for item in ledger.get("entries", ()) if item.get("kind") == "import")
    gl_mapping_leases = any(item.get("symbol") in _GL_MAPPING_SYMBOLS
                           for item in ledger.get("entries", ()) if item.get("kind") == "import")
    entries = [item for item in ledger.get("entries", ()) if _is_d4_entry(item,
        pointer_slots=pointer_slots, error_strings=error_strings, shader_sources=shader_sources,
        gl_buffer_offsets=gl_buffer_offsets, framebuffer_trace=framebuffer_trace,
        gl_owned_pointers=gl_mapping_leases, gl_buffer_shadows=gl_mapping_leases,
        host_results=host_results)]
    if not entries:
        raise InputError("SR_D4_PLAN: the boundary ledger has no marshal cohort")
    selected_symbols = {str(item["symbol"]) for item in entries}
    for item in ledger.get("entries", ()) if host_results else ():
        symbol = str(item.get("symbol"))
        # A direct pointer result outside the guest window traps at runtime.
        if (item.get("kind") == "import" and item.get("boundary_class") == "HLE_DIRECT"
                and str(item.get("return_class", "")).startswith("gptr(")
                and symbol not in selected_symbols | _ARGUMENT_RESULTS):
            raise InputError(f"SR_D4_HOST_RESULT: {symbol} returns native storage "
                             "without a guest copy")
    by_symbol = {str(item["symbol"]): item for item in entries}
    if len(by_symbol) != len(entries):
        raise InputError("SR_D4_PLAN: duplicate marshal symbols")

    operations = []
    for operation, symbol in enumerate(sorted(by_symbol), start=1):
        entry = by_symbol[symbol]
        references = []
        for value in [*(str(item["class"]) for item in entry["parameters"]),
                      str(entry["return_class"])]:
            family = _class_family(value)
            if family is not None:
                kind, name = family
                if symbol in {"gethostbyaddr", "gethostbyname"} and name == "struct hostent":
                    kind, name = "layout", "hostent32"
                elif symbol == "getpwuid" and name == "struct passwd":
                    kind, name = "layout", "passwd32"
                references.append({"kind": kind, "name": name})
        operations.append({
            "operation": operation,
            "symbol": symbol,
            "ledger_boundary_class": entry["boundary_class"],
            "route": _operation_route(symbol),
            "family_references": sorted(references, key=lambda item: (item["kind"], item["name"])),
        })

    selected = set(by_symbol)
    slots = [
        {"image": str(item["image"]), "symbol": str(item["symbol"]),
         "guest_address": int(item["guest_address"]),
         "operation": next(op["operation"] for op in operations
                           if op["symbol"] == item["symbol"])}
        for item in thunk_plan.get("trampolines", ()) if item.get("symbol") in selected
    ]
    slots.sort(key=lambda item: item["guest_address"])

    layout_families = [
        {"name": name, **copy.deepcopy(value),
         "comparison": "logical_object"}
        for name, value in sorted(_layout_families_for_symbols(selected).items())
    ]
    handles = sorted(_handle_families_for_symbols(selected))
    body: dict[str, Any] = {
        "schema": SR_MARSHAL_PLAN_SCHEMA,
        "schema_version": SR_MARSHAL_PLAN_VERSION,
        "boundary_ledger_id": ledger.get("boundary_ledger_id"),
        "thunk_plan_id": thunk_plan.get("thunk_plan_id"),
        "layout_families": layout_families,
        "handle_families": handles,
        "operations": operations,
        "slots": slots,
        "jni_functions": [dict(item) for item in _JNI_FUNCTIONS],
        "summary": {
            "symbols": len(operations),
            "per_importer_slots": len(slots),
            "layout_families": len(layout_families),
            "handle_families": len(handles),
            "jni_functions": len(_JNI_FUNCTIONS),
            "logical_object_families": len(layout_families),
        },
    }
    if pointer_slots:
        body["pointer_slots"] = True
    if error_strings:
        body["error_strings"] = True
    if host_results:
        body["host_results"] = "guest_copy_v1"
    if file_views:
        body["file_views"] = "bionic_ilp32_descriptor_status_v1"
    if shader_sources:
        body['shader_sources'] = True
    if gl_buffer_offsets:
        body['gl_buffer_offsets'] = 'current_context_unsigned_offset_v1'
    if framebuffer_trace:
        body['framebuffer_trace'] = 'guest_host_post_call_status_v1'
    if gl_mapping_leases:
        body['gl_buffer_shadows'] = 'tracked_cpu_uploads_v1'
    if gl_owned_pointers:
        body['gl_owned_pointers'] = 'immutable_strings_snapshot_map_leases_v1'
    body["marshal_plan_id"] = stable_digest(body)
    validate_marshal_plan(body, ledger=ledger, thunk_plan=thunk_plan)
    return body


def validate_marshal_plan(plan: Mapping[str, Any], *, ledger: Mapping[str, Any] | None = None,
                          thunk_plan: Mapping[str, Any] | None = None) -> None:
    if plan.get("schema") != SR_MARSHAL_PLAN_SCHEMA or plan.get("schema_version") != 1:
        raise InputError("SR_D4_PLAN: invalid schema")
    if "pointer_slots" in plan and plan["pointer_slots"] is not True:
        raise InputError("SR_D4_PLAN: invalid pointer-slot contract")
    if "error_strings" in plan and plan["error_strings"] is not True:
        raise InputError("SR_D4_PLAN: invalid error-string contract")
    if "host_results" in plan and plan["host_results"] != "guest_copy_v1":
        raise InputError("SR_D4_PLAN: invalid native-result contract")
    if "file_views" in plan and plan["file_views"] != "bionic_ilp32_descriptor_status_v1":
        raise InputError("SR_D4_PLAN: invalid FILE view contract")
    if 'shader_sources' in plan and plan['shader_sources'] is not True:
        raise InputError('SR_D4_PLAN: invalid shader-source contract')
    if 'gl_buffer_offsets' in plan and plan['gl_buffer_offsets'] != 'current_context_unsigned_offset_v1':
        raise InputError('SR_D4_PLAN: invalid GL buffer-offset contract')
    if 'framebuffer_trace' in plan and plan['framebuffer_trace'] != 'guest_host_post_call_status_v1':
        raise InputError('SR_D4_PLAN: invalid framebuffer diagnostic contract')
    if 'gl_owned_pointers' in plan and plan['gl_owned_pointers'] != 'immutable_strings_snapshot_map_leases_v1':
        raise InputError('SR_D4_PLAN: invalid GL ownership contract')
    if 'gl_buffer_shadows' in plan and plan['gl_buffer_shadows'] != 'tracked_cpu_uploads_v1':
        raise InputError('SR_D4_PLAN: invalid GL upload shadow contract')
    operations = plan.get("operations")
    slots = plan.get("slots")
    layouts = plan.get("layout_families")
    handles = plan.get("handle_families")
    if not all(isinstance(value, list) for value in (operations, slots, layouts, handles)):
        raise InputError("SR_D4_PLAN: incomplete declarations")
    symbols = [str(item.get("symbol")) for item in operations]
    if bool(set(symbols) & GL_OWNED_POINTERS.keys()) != ('gl_owned_pointers' in plan):
        raise InputError('SR_D4_PLAN: GL lifecycle closure differs')
    if 'gl_buffer_shadows' in plan and not (set(symbols) & _GL_MAPPING_SYMBOLS):
        raise InputError('SR_D4_PLAN: GL shadow lifecycle closure differs')
    if symbols != sorted(set(symbols)) or [item.get("operation") for item in operations] != list(
            range(1, len(operations) + 1)):
        raise InputError("SR_D4_PLAN: operations are not deterministic")
    layout_names = [str(item.get("name")) for item in layouts]
    expected_handles = _handle_families_for_symbols(symbols)
    if layout_names != sorted(_layout_families_for_symbols(symbols)) or handles != sorted(expected_handles):
        raise InputError("SR_D4_PLAN: family declarations differ")
    for name in ('va_list32', 'z_stream32'):
        if name not in layout_names: continue
        expected = {'name': name, 'comparison': 'logical_object',
                    **_layout_families_for_symbols(symbols)[name]}
        if next(item for item in layouts if item['name'] == name) != expected:
            raise InputError('SR_D4_PLAN: variadic layout differs' if name == 'va_list32' else
                             'SR_D4_PLAN: zlib layout differs')
    if any(item.get("comparison") != "logical_object" or not item.get("adapter")
           or type(item.get("source_size")) is not int or type(item.get("target_size")) is not int
           or item["source_size"] <= 0 or item["target_size"] <= 0 for item in layouts):
        raise InputError("SR_D4_PLAN: a layout family is incomplete")
    known_layouts = set(layout_names)
    known_handles = set(handles)
    for operation in operations:
        for reference in operation.get("family_references", ()):
            kind, name = reference.get("kind"), reference.get("name")
            if kind == "layout" and name not in known_layouts:
                raise InputError(f"SR_D4_PLAN: undeclared layout family {name}")
            if kind == "handle" and name not in known_handles:
                raise InputError(f"SR_D4_PLAN: undeclared handle family {name}")
            if kind not in {"layout", "handle", "callback"}:
                raise InputError("SR_D4_PLAN: invalid family reference")
    slot_keys = [(str(item.get("image")), str(item.get("symbol"))) for item in slots]
    if len(slot_keys) != len(set(slot_keys)) or any(symbol not in set(symbols)
                                                    for _, symbol in slot_keys):
        raise InputError("SR_D4_PLAN: slot coverage is malformed")
    if plan.get("marshal_plan_id") != stable_digest({
            key: copy.deepcopy(value) for key, value in plan.items()
            if key != "marshal_plan_id"}):
        raise InputError("SR_D4_PLAN: artifact identity differs")
    if ledger is not None:
        expected_symbols = {str(item["symbol"]) for item in ledger["entries"]
                            if _is_d4_entry(item, pointer_slots=plan.get("pointer_slots") is True,
                                            error_strings=plan.get("error_strings") is True,
                                            shader_sources=plan.get('shader_sources') is True,
                                            gl_buffer_offsets='gl_buffer_offsets' in plan,
                                            framebuffer_trace='framebuffer_trace' in plan,
                                            gl_owned_pointers=bool(set(symbols) & _GL_MAPPING_SYMBOLS),
                                            gl_buffer_shadows='gl_buffer_shadows' in plan,
                                            host_results='host_results' in plan)}
        requires_gl_owned = any(item.get('symbol') in GL_OWNED_POINTERS
                                for item in ledger['entries'] if item.get('kind') == 'import')
        if requires_gl_owned != ('gl_owned_pointers' in plan):
            raise InputError('SR_D4_PLAN: GL lifecycle closure differs')
        if set(symbols) != expected_symbols or plan.get("boundary_ledger_id") != ledger.get("boundary_ledger_id"):
            raise InputError("SR_D4_PLAN: ledger coverage differs")
    if thunk_plan is not None:
        expected_slots = {
            (str(item["image"]), str(item["symbol"]))
            for item in thunk_plan["trampolines"] if str(item["symbol"]) in set(symbols)
        }
        if set(slot_keys) != expected_slots or plan.get("thunk_plan_id") != thunk_plan.get("thunk_plan_id"):
            raise InputError("SR_D4_PLAN: D2 slot coverage differs")


def generate_marshal_plan(ledger_path: Path, thunk_plan_path: Path, output: Path) -> dict[str, Any]:
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D4_OUTPUT: output namespace is not empty: {output}")
    ledger = load_boundary_ledger(ledger_path)
    thunk_plan = load_thunk_plan(thunk_plan_path)
    plan = build_marshal_plan(ledger, thunk_plan)
    output.mkdir(parents=True, exist_ok=True)
    write_json(output / "marshal-plan.json", plan)
    return plan


def _wrap_boundary_data(path: Path, thunk_plan: Mapping[str, Any], *, file_views: bool) -> None:
    """Make the accepted D2 DATA initializer the product's one-time entry.

    The product's registration maps only the zero boundary image, so the
    table backing granules are committed here. On Android a constructor in
    the boundary owner calls it; the Linux M0 loader calls it explicitly.
    Stdio views are pre-bound only when the guest imports __sF (DMTest does
    not).
    """
    text = path.read_text()
    definition = ('__attribute__((visibility("hidden")))\n'
                  'int sr_boundary_data_initialize(uint8_t *window) {')
    if text.count(definition) != 1:
        raise InputError('SR_D4_FILE_DATA: unrecognized D2 data initializer')
    text = text.replace(definition, 'static int sr_boundary_data_initialize_d2(uint8_t *window) {', 1)
    objects = {item['symbol']: item for item in thunk_plan['data_objects']}
    backing = [(int(item['backing_guest_address']),
                int(item['backing_guest_address']) + int(item['backing_size']))
               for item in objects.values() if 'backing_guest_address' in item]
    lines = ['', '#include "sr_runtime.h"', '#include <errno.h>',
             'extern int sr_rt_marshal_file_prebind(unsigned char *, unsigned int);',
             '__attribute__((visibility("hidden")))',
             'int sr_boundary_data_initialize(uint8_t *window) {',
             '  static int initialized;',
             '  if (initialized) return 0;',
             '  int status = 0;']
    if backing:
        granule = 0x10000
        low = min(start for start, _ in backing) & ~(granule - 1)
        high = (max(end for _, end in backing) + granule - 1) & ~(granule - 1)
        lines += [f'  if (!sr_rt_window_writable(UINT32_C(0x{low:08x}), UINT32_C(0x{high - low:08x})))',
                  f'    status = sr_rt_window_commit(UINT32_C(0x{low:08x}), UINT32_C(0x{high:08x}),'
                  ' SR_PROT_READ_WRITE);']
    lines.append('  if (status == 0) status = sr_boundary_data_initialize_d2(window);')
    if file_views and '__sF' in objects:
        lines.append(f'  if (status == 0) status = sr_rt_marshal_file_prebind(window, '
                     f'UINT32_C(0x{int(objects["__sF"]["guest_address"]):08x}));')
    lines += ['  if (status == 0) initialized = 1;', '  return status;', '}', '']
    # Android has no M0 loader call. This object links after the owner's
    # runtime registration constructor, which maps the boundary image first;
    # an unmapped boundary aborts instead of leaving zero libc DATA.
    first = min(int(item['guest_address']) for item in objects.values())
    lines += ['#if defined(__ANDROID__)', '#include <stdio.h>', '#include <stdlib.h>',
              '__attribute__((constructor)) static void sr_boundary_data_constructor(void) {',
              '  uint8_t *window = (uint8_t *)sr_rt_window_base();',
              f'  int status = window != 0 && sr_rt_window_writable(UINT32_C(0x{first:08x}), 4) ?',
              '      sr_boundary_data_initialize(window) : EINVAL;',
              '  if (status != 0) {',
              '    fprintf(stderr, "boundary DATA initialization failed: %d\\n", status);',
              '    abort();', '  }', '}', '#endif', '']
    path.write_text(text + '\n'.join(lines))


def generate_marshal_kit(ledger_path: Path, thunk_kit: Path,
                         output: Path, *, pointer_slots: bool = False, error_strings: bool = False,
                         live_observations: bool = False, file_views: bool = False,
                         shader_sources: bool = False, gl_buffer_offsets: bool = False,
                         framebuffer_trace: bool = False,
                         host_results: bool = False,
                         refresh_direct_calls: bool = False,
                         math_intrinsics: bool = False,
                         fast_validation: bool = False) -> dict[str, Any]:
    """Create a D4 source kit as an immutable overlay on an accepted D2 kit."""

    if (math_intrinsics or fast_validation) and not refresh_direct_calls:
        raise InputError("SR_D4_BOUNDARY: optimized bridges require current direct-call sources")

    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D4_OUTPUT: output namespace is not empty: {output}")
    required = (
        "thunk-plan.json", "sr_reverse_templates.S", "sr_thunk_support.c",
        "sr_boundary_data.c", "include/sr_runtime.h",
    )
    missing = [name for name in required if not (thunk_kit / name).is_file()]
    if missing:
        raise InputError(f"SR_D4_D2_KIT: missing accepted input {missing[0]}")
    ledger = load_boundary_ledger(ledger_path)
    thunk_plan = load_thunk_plan(thunk_kit / "thunk-plan.json")
    if thunk_plan.get("stub_mode"):
        raise InputError("SR_D4_D2_KIT: marshal overlay requires a full-mode D2 kit")
    plan = build_marshal_plan(ledger, thunk_plan, pointer_slots=pointer_slots,
                              error_strings=error_strings, file_views=file_views,
                              shader_sources=shader_sources, gl_buffer_offsets=gl_buffer_offsets,
                              framebuffer_trace=framebuffer_trace, host_results=host_results)
    output.mkdir(parents=True, exist_ok=True)
    for name in required[:4]:
        shutil.copyfile(thunk_kit / name, output / name)
    _wrap_boundary_data(output / 'sr_boundary_data.c', thunk_plan, file_views=file_views)
    include = output / "include"
    include.mkdir()
    root = Path(__file__).resolve().parents[2]
    shutil.copytree(root / 'native/sr_marshal/frontend', output / 'frontend')
    # D4 consumes the current runtime-owner ABI (including the D3 signal
    # boundary) while retaining the accepted D2 thunk-plan identity.
    shutil.copyfile(root / "native" / "sr_runtime" / "sr_runtime.h",
                    include / "sr_runtime.h")
    shutil.copyfile(root / "native" / "sr_runtime" / "sr_fp_status.h",
                    include / "sr_fp_status.h")
    shutil.copyfile(root / "native" / "sr_runtime" / "sr_tls29.h",
                    include / "sr_tls29.h")
    shutil.copyfile(root / "native" / "sr_marshal" / "sr_marshal.h",
                    include / "sr_marshal.h")
    shutil.copyfile(root / 'native/sr_marshal/sr_marshal_sysconf.inc',
                    include / 'sr_marshal_sysconf.inc')
    for name in ('sr_marshal_varargs.h', 'sr_marshal_printf.inc', 'sr_marshal_scanf.inc', 'sr_marshal_zlib.inc'):
        shutil.copyfile(root / 'native/sr_marshal' / name, include / name)
    if framebuffer_trace:
        shutil.copyfile(root / "native/sr_marshal/sr_gl_capture.h", include / "sr_gl_capture.h")
    shutil.copyfile(root / "native" / "sr_marshal" / "build-android.sh",
                    output / "build-android.sh")
    (output / "build-android.sh").chmod(0o755)

    entries = {str(item["symbol"]): item for item in ledger["entries"]
               if item["kind"] == "import"}
    selected_symbols = {str(item["symbol"]) for item in plan["operations"]}
    for image in thunk_plan["libraries"]:
        source_directory = thunk_kit / _safe_name(image)
        directory = output / _safe_name(image)
        if not source_directory.is_dir():
            raise InputError(f"SR_D4_D2_KIT: missing importer source for {image}")
        directory.mkdir()
        for name in ("sr_thunks.c", "sr_trampolines.c"):
            shutil.copyfile(source_directory / name, directory / name)
        records = [item for item in thunk_plan["trampolines"]
                   if item["image"] == image]
        image_entries = [entries[str(item["symbol"])] for item in records]
        if refresh_direct_calls:
            # A fresh native-product artifact binds current boundary sources.
            # Leave accepted D2 inputs and their plan/cache identity untouched.
            direct = [entry for entry in image_entries if entry["boundary_class"] == "HLE_DIRECT"]
            (directory / "sr_thunks.c").write_text(
                _direct_c(image, direct, math_intrinsics=math_intrinsics,
                          fast_validation=fast_validation), encoding="utf-8")
        image_marshal_symbols = {
            str(item["symbol"]) for item in records
            if str(item["symbol"]) in selected_symbols
        }
        (directory / "sr_thunks.S").write_text(
            marshal_overlay_assembly(image_entries, sorted(image_marshal_symbols),
                                     math_intrinsics=math_intrinsics),
            encoding="utf-8")
        marshal_entries = [entry for entry in image_entries
                           if str(entry["symbol"]) in image_marshal_symbols]
        (directory / "sr_marshal_calls.c").write_text(
            _marshal_calls_c(image, marshal_entries, error_strings=error_strings,
                             live_observations=live_observations, file_views=file_views,
                             gl_buffer_offsets=gl_buffer_offsets,
                             framebuffer_trace=framebuffer_trace,
                             gl_owned_pointers=bool(selected_symbols & _GL_MAPPING_SYMBOLS),
                             gl_buffer_shadows='gl_buffer_shadows' in plan), encoding="utf-8")

    # Preserve the accepted D2 artifact byte-for-byte and bind the new D4
    # identity separately at the overlay boundary.
    shutil.copyfile(thunk_kit / "thunk-plan.json", output / "thunk-plan.json")
    write_json(output / "marshal-plan.json", plan)
    summary = plan["summary"]
    (output / "summary.tsv").write_text(
        "schema\tarmport_sr_d4_gate_v1\n"
        "decision\tGENERATED\n" +
        "".join(f"{key}\t{value}\n" for key, value in summary.items()),
        encoding="utf-8")
    return plan


def compile_marshal_kit(output: Path, *, compiler: Path | None = None,
                        target: str = "linux-aarch64") -> dict[str, Any]:
    """Compile every D4 generated and native source without linking imports."""

    plan = load_marshal_plan(output / "marshal-plan.json")
    thunk_plan = load_thunk_plan(output / "thunk-plan.json")
    if plan.get("thunk_plan_id") != thunk_plan.get("thunk_plan_id"):
        raise InputError("SR_D4_COMPILE: D2 overlay identity differs")
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D4_COMPILER_MISSING")
    executable = Path(selected)
    if not executable.is_file() or not executable.stat().st_mode & 0o111:
        raise ToolchainError("SR_D4_COMPILER_MISSING")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_marshal"
    hle = root / "native" / "sr_hle"
    objects = output / f"objects-{_safe_name(target)}"
    if objects.exists():
        raise InputError(f"SR_D4_OUTPUT: compile namespace exists: {objects}")
    objects.mkdir()
    # Only declared guest importers belong to this compile gate. Frontend JNI
    # is built by the native product owner with its Android/JDK headers.
    images = sorted({str(row['image']) for row in thunk_plan['trampolines']})
    sources = [source for suffix in ('*.c', '*.S') for image in images
               for source in sorted((output / _safe_name(image)).glob(suffix))]
    sources += [output / "sr_reverse_templates.S", output / "sr_thunk_support.c",
                output / "sr_boundary_data.c"]
    sources += [native / name for name in _MARSHAL_NATIVE_SOURCES]
    commands = []
    for index, source in enumerate(sources):
        object_path = objects / f"{index:03d}-{source.parent.name}-{source.stem}.o"
        command = [str(executable), "-D_GNU_SOURCE", "-march=armv8-a", "-fPIC",
                   "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
                   "-pthread", "-I", str(output / "include"), "-I", str(hle),
                   "-I", str(native), "-c", str(source), "-o", str(object_path)]
        if source.suffix == ".c":
            command[1:1] = ["-std=c11", "-O2", "-fno-builtin"]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        commands.append({"source": str(source.relative_to(output))
                         if source.is_relative_to(output) else f"native/{source.name}",
                         "returncode": completed.returncode})
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines()
                           if line.strip()), "D4 source compile failed")
            raise ToolchainError(f"SR_D4_COMPILE_FAILED: {source.name}: {detail}")
    report = {
        "schema": "armport_sr_d4_compile_v1", "decision": "PASS",
        "target": target, "sources": len(sources), "objects": len(commands),
        "commands": commands,
    }
    write_json(output / f"compile-{_safe_name(target)}.json", report)
    return report


def _link_linux_marshal_fixture(kit: Path, output: Path, compiler: str) -> None:
    root = Path(__file__).resolve().parents[2]
    marshal = root / "native" / "sr_marshal"
    hle = root / "native" / "sr_hle"
    hle_sources = [hle / name for name in (
        "sr_hle_core.c", "sr_hle_format.c", "sr_hle_syscall.c",
        "sr_hle_thread.c", "sr_hle_width.c", "sr_opensl.c", "sr_opensl.S",
    )]
    marshal_sources = [marshal / name for name in _MARSHAL_NATIVE_SOURCES]
    output.mkdir(parents=True)
    flags = [compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
             "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
             "-Werror", "-pthread", "-I", str(kit / "include"), "-I", str(hle),
             "-I", str(marshal)]
    fmod = kit / _safe_name("libfmodex.so")
    mbexp = kit / _safe_name("libMBExpMobile.so")
    commands = [
        [*flags, "-shared", str(fmod / "sr_thunks.c"), str(fmod / "sr_thunks.S"),
         str(fmod / "sr_trampolines.c"), str(fmod / "sr_marshal_calls.c"),
         *(str(item) for item in hle_sources), *(str(item) for item in marshal_sources),
         "-ldl", "-Wl,-soname,libfmodex.so", "-Wl,-z,max-page-size=16384",
         "-o", str(output / "libfmodex.so")],
        [*flags, "-shared", str(mbexp / "sr_thunks.c"), str(mbexp / "sr_thunks.S"),
         str(mbexp / "sr_trampolines.c"), str(mbexp / "sr_marshal_calls.c"),
         "-L", str(output), "-Wl,--no-as-needed", "-Wl,-rpath,$ORIGIN",
         "-l:libfmodex.so", "-Wl,-soname,libMBExpMobile.so",
         "-Wl,-z,max-page-size=16384", "-o", str(output / "libMBExpMobile.so")],
    ]
    for command in commands:
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines()
                           if line.strip()), "D4 product fixture link failed")
            raise ToolchainError(f"SR_D4_LINK_FAILED: {detail}")


def audit_sr_marshal_linkage(kit: Path, libraries: Path, report_path: Path, *,
                             target: str, product: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Prove one D4 bridge owner, per-importer host calls, and hidden helpers."""

    plan = load_marshal_plan(kit / "marshal-plan.json")
    expected_by_image: dict[str, set[str]] = {}
    for item in plan["slots"]:
        expected_by_image.setdefault(str(item["image"]), set()).add(str(item["symbol"]))
    if product is not None:
        from .sr_product import validate_product_profile
        validate_product_profile(product)
        images = {r["name"] for r in product["libraries"]}
        declared_owner = product["runtime_owner"]
    else:
        images, declared_owner = set(expected_by_image), None
    if not set(expected_by_image) <= images or {p.name for p in libraries.glob("*.so")} != images:
        raise InputError("SR_D4_AUDIT: library set differs from declared ownership")
    providers = 0
    importer_bridge_calls = 0
    expected_host_calls = 0
    observed_host_calls = 0
    helper_exports = 0
    alignment_violations = 0
    bridge_calls: dict[str, int] = {}
    provider_images: list[str] = []
    for image in sorted(images):
        path = libraries / image
        if not path.is_file():
            raise InputError(f"SR_D4_AUDIT: missing {image}")
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN":
                raise InputError(f"SR_D4_AUDIT: invalid ELF {image}")
            alignment_violations += sum(
                segment["p_type"] == "PT_LOAD" and int(segment["p_align"]) < 16384
                for segment in elf.iter_segments()
            )
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                raise InputError(f"SR_D4_AUDIT: no dynamic symbols in {image}")
            symbols = list(dynsym.iter_symbols())
            local_providers = sum(symbol.name == "sr_rt_marshal_wide_in" and
                                  symbol["st_shndx"] != "SHN_UNDEF" for symbol in symbols)
            providers += local_providers
            if local_providers: provider_images.append(image)
            helper_exports += sum(
                symbol.name.startswith(("sr_marshal_", "sr_marshal_hostcall_"))
                for symbol in symbols
            )
            plt: set[str] = set()
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                table = elf.get_section(section["sh_link"])
                plt.update(table.get_symbol(reloc["r_info_sym"]).name
                           for reloc in section.iter_relocations())
        expected = expected_by_image.get(image, set()) - set(_SPECIAL_OPERATIONS) - set(_LOCAL_OPERATIONS)
        missing = expected - plt
        if missing:
            sample = ", ".join(sorted(missing)[:5])
            raise InputError(f"SR_D4_AUDIT: {image} missing host calls: {sample}")
        expected_host_calls += len(expected)
        observed_host_calls += len(expected & plt)
        bridge_calls[image] = sum(name.startswith("sr_rt_marshal_") for name in plt)
    owner = provider_images[0] if len(provider_images) == 1 else None
    importer_bridge_calls = sum(n for image, n in bridge_calls.items() if image != owner)
    # Every non-owner special-operation importer must reach the shared bridge.
    # Single-owner products need no artificial second consumer.
    missing_bridge = any(image != owner and set(symbols) & (set(_SPECIAL_OPERATIONS) | set(_LOCAL_OPERATIONS)) and
                         not bridge_calls[image] for image, symbols in expected_by_image.items())
    if (providers != 1 or (declared_owner is not None and owner != declared_owner) or
            missing_bridge or helper_exports or alignment_violations):
        raise InputError("SR_D4_AUDIT: marshal ownership or visibility differs")
    report: dict[str, Any] = {
        "schema": "armport_sr_d4_link_audit_v1", "decision": "PASS",
        "target": target, "libraries": len(images), "marshal_symbols": plan["summary"]["symbols"],
        "marshal_slots": plan["summary"]["per_importer_slots"],
        "bridge_providers": providers, "importer_bridge_plt": importer_bridge_calls,
        "expected_host_plt": expected_host_calls, "observed_host_plt": observed_host_calls,
        "hidden_helper_export_violations": helper_exports,
        "load_alignment_violations": alignment_violations,
    }
    write_json(report_path, report)
    return report


def run_sr_marshal_linux_link_gate(kit: Path, output: Path) -> dict[str, Any]:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_D4_COMPILER_MISSING: gcc")
    _link_linux_marshal_fixture(kit, output, compiler)
    return audit_sr_marshal_linkage(kit, output, output / "link-audit.json",
                                    target="linux-aarch64")


def run_sr_marshal_linux_gate(output_dir: Path, *,
                              pointer_entries: list[Mapping[str, Any]] | None = None,
                              error_entries: list[Mapping[str, Any]] | None = None,
                              file_entries: list[Mapping[str, Any]] | None = None,
                              shader_entries: list[Mapping[str, Any]] | None = None,
                              caller_entries: list[Mapping[str, Any]] | None = None,
                              gl_buffer_entries: list[Mapping[str, Any]] | None = None,
                              atomic_entries: list[Mapping[str, Any]] | None = None,
                              contract_entries: list[Mapping[str, Any]] | None = None,
                              contract_fixture: Path | None = None,
                              contract_provider: Path | None = None,
                              contract_imports: bool = False) -> dict[str, Any]:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_D4_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_marshal"
    runtime = root / "native" / "sr_runtime"
    hle = root / "native" / "sr_hle"
    output_dir.mkdir(parents=True, exist_ok=True)
    binary = output_dir / "sr-d4-linux-gate"
    sources = [native / name for name in (
        "sr_marshal_activity.c", "sr_marshal_handle.c", "sr_marshal_jni.c",
        "sr_marshal_wide.c",
    )]
    command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
        "-fno-builtin", "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
        "-pthread", "-I", str(runtime), "-I", str(hle), "-I", str(native),
        *(str(source) for source in sources),
        str(native / "tests" / "marshal_linux_tests.c"), "-o", str(binary),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                      "native marshal build failed")
        raise ToolchainError(f"SR_D4_BUILD_FAILED: {detail}")
    executed = subprocess.run([str(binary)], check=False, capture_output=True,
                              text=True, timeout=60)
    if executed.returncode or "SR-D4 Linux marshal gate PASS" not in executed.stdout:
        detail = (executed.stderr or executed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D4_GATE_FAILED: {detail}")
    bridge_binary = output_dir / "sr-d4-linux-bridge-gate"
    bridge_sources = [native / name for name in _MARSHAL_NATIVE_SOURCES]
    bridge_sources += [hle / name for name in (
        "sr_hle_core.c", "sr_hle_thread.c", "sr_hle_width.c",
    )]
    if caller_entries:
        importer = _marshal_calls_c('caller_test', caller_entries)
        importer += '\n__attribute__((visibility("default")))\n'
        importer += 'void sr_test_import(unsigned operation, struct sr_marshal_frame *f) {\n  switch (operation) {\n'
        for entry in caller_entries:
            symbol = entry['symbol']
            importer += (f'  case {_SPECIAL_OPERATIONS[symbol]}: '
                         f'sr_marshal_hostcall_{_safe_name(symbol)}(f); return;\n')
        importer += '  default: f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;\n  }\n}\n'
        for name in ('caller_a', 'caller_b'):
            source = output_dir / (name+'.c')
            source.write_text(importer)
            built = subprocess.run([compiler, '-shared', '-fPIC', '-O2', '-fno-builtin',
                '-I', str(runtime), '-I', str(native), str(source),
                '-Wl,-z,now,-z,norelro', '-o', str(output_dir/(name+'.so'))],
                capture_output=True, text=True)
            if built.returncode:
                raise ToolchainError('SR_D4_CALLER_BUILD: '+built.stderr[:400])
        audit_special_import_slots({'slots': [dict(image=name+'.so', symbol=e['symbol'])
            for name in ('caller_a', 'caller_b') for e in caller_entries]}, output_dir)
        bridge_sources.append(native/'tests/marshal_import_linux_tests.c')
    if file_entries:
        file_source = output_dir / "sr-file-calls.c"
        file_source.write_text(_marshal_calls_c("file_test", file_entries, file_views=True))
        bridge_sources += [file_source, hle / 'sr_hle_format.c']
    if shader_entries:
        shader_source = output_dir / 'sr-shader-calls.c'
        shader_source.write_text(_marshal_calls_c('shader_test', shader_entries))
        bridge_sources.append(shader_source)
    if gl_buffer_entries:
        gl_source = output_dir / 'sr-gl-buffer-calls.c'
        gl_source.write_text(_marshal_calls_c('gl_buffer_test', gl_buffer_entries, gl_buffer_offsets=True))
        bridge_sources.append(gl_source)
    if pointer_entries:
        pointer_source = output_dir / "sr-pointer-calls.c"
        pointer_source.write_text(_marshal_calls_c("pointer_test", pointer_entries))
        bridge_sources.append(pointer_source)
    if error_entries:
        error_source = output_dir / "sr-error-calls.c"
        error_source.write_text(_marshal_calls_c("error_test", error_entries, error_strings=True))
        bridge_sources.append(error_source)
    if atomic_entries:
        if {e['symbol'] for e in atomic_entries} != set(LEGACY_ATOMICS):
            raise InputError('SR_D4_ATOMIC: independent gate requires the complete category')
        atomic_source = output_dir / 'sr-atomic-calls.c'
        atomic_source.write_text(_marshal_calls_c('atomic_test', atomic_entries))
        atomic_assembly = output_dir / 'sr-atomic-thunks.S'
        atomic_assembly.write_text(marshal_overlay_assembly(atomic_entries, sorted(LEGACY_ATOMICS)))
        bridge_sources += [atomic_source, atomic_assembly,
                           native / 'tests/legacy_atomic_tests.c',
                           root / 'native/sr_thunk/tests/gles_scalar_invoke.S']
    if contract_entries:
        if contract_fixture is None or not contract_fixture.is_file():
            raise InputError('SR_D4_CONTRACT: independent native fixture required')
        overlaid = {e['symbol'] for e in contract_entries
                    if e['boundary_class'] == 'HLE_DIRECT' and e['symbol'] in _HOST_OWNED_RESULTS}
        direct = [e for e in contract_entries
                  if e['boundary_class'] == 'HLE_DIRECT' and e['symbol'] not in overlaid]
        adapted = [e for e in contract_entries
                   if e['boundary_class'] != 'HLE_DIRECT' or e['symbol'] in overlaid]
        if contract_imports:
            if not adapted or any(e['symbol'] not in _SPECIAL_OPERATIONS for e in adapted):
                raise InputError('SR_D4_CONTRACT: importer fixture requires native special operations')
            importer = _marshal_calls_c('contract_import_test', adapted)
            importer += '\n__attribute__((visibility("default")))\n'
            importer += 'void sr_test_contract_import(unsigned op, struct sr_marshal_frame *f) {\n switch (op) {\n'
            for entry in adapted:
                symbol = entry['symbol']
                importer += (f' case {_SPECIAL_OPERATIONS[symbol]}: '
                             f'sr_marshal_hostcall_{_safe_name(symbol)}(f); return;\n')
            importer += ' default: f->status = SR_TRAP_IMPORT_UNIMPLEMENTED;\n }\n}\n'
            for name in ('contract_a', 'contract_b'):
                source = output_dir / (name+'.c')
                source.write_text(importer)
                built = subprocess.run([compiler, '-shared', '-fPIC', '-O2', '-fno-builtin',
                    '-I', str(runtime), '-I', str(native), str(source),
                    '-Wl,-z,now,-z,norelro', '-o', str(output_dir/(name+'.so'))],
                    capture_output=True, text=True)
                if built.returncode:
                    raise ToolchainError('SR_D4_CONTRACT_IMPORT: '+built.stderr[-1600:])
            audit_special_import_slots({'slots': [dict(image=name+'.so', symbol=e['symbol'])
                for name in ('contract_a', 'contract_b') for e in adapted]}, output_dir)
        source = output_dir / 'sr-contract-calls.c'
        source.write_text(_marshal_calls_c('contract_test', adapted))
        if direct:
            direct_source = output_dir / 'sr-contract-direct.c'
            direct_source.write_text(_direct_c('contract_direct', direct))
            bridge_sources.append(direct_source)
        assembly = output_dir / 'sr-contract-thunks.S'
        assembly.write_text(marshal_overlay_assembly(contract_entries, [e['symbol'] for e in adapted]))
        bridge_sources += [source, assembly, contract_fixture]
        if not atomic_entries:
            bridge_sources.append(root / 'native/sr_thunk/tests/gles_scalar_invoke.S')
    bridge_command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-DSR_TEST_GL_OWNED_DISPATCH", "-march=armv8-a", "-O2",
        "-fno-builtin", "-ffunction-sections", "-fdata-sections",
        "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror", "-pthread",
        "-I", str(runtime), "-I", str(hle), "-I", str(native),
        *(str(source) for source in bridge_sources),
        str(native / "tests" / "marshal_bridge_linux_tests.c"),
        "-Wl,--gc-sections", "-ldl", "-o", str(bridge_binary),
    ]
    if caller_entries:
        bridge_command += ['-Wl,--export-dynamic-symbol=sr_rt_marshal_dispatch_import',
                           '-Wl,--export-dynamic-symbol=glShaderSource',
                           '-Wl,--export-dynamic-symbol=eglGetConfigs', '-DSR_TEST_CALLER_IMPORTS',
                           '-DSR_TEST_IMPORT_DIRECTORY="'+str(output_dir.resolve())+'"']
    if pointer_entries:
        bridge_command.insert(1, "-DSR_TEST_POINTER_SLOTS")
    if error_entries:
        bridge_command.insert(1, "-DSR_TEST_ERROR_STRINGS")
    if file_entries:
        bridge_command.insert(1, "-DSR_TEST_FILE_VIEWS")
    if shader_entries:
        bridge_command.insert(1, '-DSR_TEST_SHADER_SOURCES')
    if gl_buffer_entries:
        bridge_command.insert(1, '-DSR_TEST_GL_BUFFER_OFFSETS')
    if atomic_entries:
        bridge_command.insert(1, '-DSR_TEST_LEGACY_ATOMICS')
    if contract_entries:
        bridge_command.insert(1, '-DSR_TEST_EXTRA_CONTRACTS')
    if contract_imports:
        if not contract_entries:
            raise InputError('SR_D4_CONTRACT: importer fixture requires contract entries')
        bridge_command += ['-Wl,--export-dynamic-symbol=sr_rt_marshal_dispatch_import',
                           '-DSR_TEST_CONTRACT_IMPORT_DIRECTORY="'+str(output_dir.resolve())+'"']
    completed = subprocess.run(bridge_command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = completed.stderr.strip()[-1600:] or "native marshal bridge build failed"
        raise ToolchainError(f"SR_D4_BUILD_FAILED: {detail}")
    environment = None
    if contract_provider is not None:
        if not contract_entries or not contract_provider.is_file():
            raise InputError('SR_D4_CONTRACT: provider requires an independent contract fixture')
        environment = dict(os.environ, LD_PRELOAD=str(contract_provider.resolve()))
    executed = subprocess.run([str(bridge_binary)], check=False, capture_output=True,
                              text=True, timeout=60, env=environment)
    if atomic_entries:
        (output_dir / 'atomic-native.log').write_text(executed.stdout + executed.stderr)
    if contract_entries:
        (output_dir / 'contract-native.log').write_text(executed.stdout + executed.stderr)
    if executed.returncode or "SR-D4 Linux marshal bridge gate PASS" not in executed.stdout:
        detail = ((executed.stderr or executed.stdout).strip()[:1000] or
                  f"native bridge exited with return code {executed.returncode}")
        raise ToolchainError(f"SR_D4_GATE_FAILED: {detail}")
    families = ["handles", "handle_generation", "local_global_lifetime", "stdio_prebind",
                "timespec", "timeval", "tm", "iovec", "msghdr", "addrinfo",
                "hostent", "passwd", "activity_callbacks", "jni_tables",
                "jni_direct_buffer", "logical_object", "unsupported_near_miss",
                "runtime_bridge_dispatch"]
    if pointer_entries:
        families.append("pointer_slot_bridge")
    if error_entries:
        families.append("error_string_bridge")
    if file_entries:
        families.append("bionic_file_view_bridge")
    if shader_entries:
        families.append('shader_string_array_bridge')
    if caller_entries:
        families.append('caller_scoped_special_imports')
    if gl_buffer_entries:
        families.append('gl_context_buffer_offset_bridge')
    if atomic_entries:
        families.append('legacy_atomic_word_bridge')
    report: dict[str, Any] = {
        "schema": "armport_sr_d4_linux_gate_v1", "decision": "PASS",
        "cases": len(families), "families": families,
    }
    write_json(output_dir / "linux-gate.json", report)
    return report


def load_marshal_plan(path: Path) -> dict[str, Any]:
    plan = read_json(path)
    validate_marshal_plan(plan)
    return plan
