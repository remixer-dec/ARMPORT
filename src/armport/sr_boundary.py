"""SR-D1 boundary ledger construction and compile-time prototype proofs.

The ledger is deliberately one content-addressed artifact.  Individual
symbols do not acquire identities: consumers bind the complete ledger and
then address entries by their stable ``kind:name`` key.
"""

from __future__ import annotations

import copy
import hashlib
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import read_json, stable_digest, write_json
from .sr_contract import SR_CONTRACT_ID
from .sr_atomic_abi import LEGACY_ATOMICS
from .sr_cxx_abi import CXX_ALLOCATIONS
from .sr_data_abi import DATA_SIZES, LEGACY_DATA_SIZES, NEW_DATA_SIZES
from .sr_libc_abi import NATIVE_LIBC_CONTRACTS
from .sr_gl_abi import GL_SCALAR_CLASSES, GL_UNIFORM_ARRAYS, GL_PIXEL_READBACKS, GL_OWNED_POINTERS


SR_BOUNDARY_SCHEMA: Final = "armport_sr_boundary_ledger_v1"
SR_BOUNDARY_SCHEMA_VERSION: Final = 1
BOUNDARY_CLASSES: Final = frozenset(
    {"G2G", "DATA", "WEAK_ABSENT", "HLE_DIRECT", "HLE_MARSHAL",
     "HLE_NATIVE", "INLINE", "EXPORT", "CALLBACK"}
)
PARAMETER_CLASSES: Final = (
    "int32", "int64_pair", "f32_softfp", "f64_softfp", "gptr(",
    "handle(", "gfnptr(", "varargs(", "struct(",
)
_DATA_SYMBOLS = frozenset(DATA_SIZES)
_SUPPORT_PREFIXES = ("_Unwind_", "__aeabi_", "__gnu_", "__cxa_")
_SUPPORT_EXACT = frozenset({"__stack_chk_fail"})
_WEAK_ABSENT = frozenset({"nv_android_init", "__cxa_type_match"})
# Optional GCC EHABI callbacks are absent from Bionic's system C++ ABI.
# A guest C++ runtime (for example fmodex's statically linked runtime) may
# provide them. Prefer that real exporter; only an unresolved weak reference
# gets the Android loader's null binding. Strong references still require a
# provider, and arbitrary unknown weak imports remain undeclared.
_OPTIONAL_CXX_HOOKS = frozenset({"__cxa_begin_cleanup", "__cxa_call_unexpected"})
_INLINE = frozenset({"sigsetjmp", "setjmp", "_setjmp"})
_NATIVE = frozenset({
    "malloc", "calloc", "realloc", "free", "__errno", "pthread_create",
    "sigaction", "siglongjmp", "longjmp", "syscall", "dlopen", "dlclose",
    "dlsym", "printf", "fprintf", "sprintf", "snprintf", "vsprintf",
    "vsnprintf", "sscanf", "__android_log_print", "fcntl", "ioctl",
})
_ERRNO = frozenset({
    "accept", "bind", "calloc", "chmod", "chown", "clock_gettime", "close",
    "connect", "fcntl", "fopen", "fseeko", "fstat", "ftello", "getaddrinfo",
    "getpeername", "getsockname", "getsockopt", "gettimeofday", "ioctl",
    "listen", "lseek", "malloc", "mkdir", "open", "pipe", "poll", "read",
    "realloc", "recv", "recvmsg", "remove", "rename", "select", "sem_init",
    "sem_post", "sem_wait", "send", "sendmsg", "setsockopt", "sigaction",
    "socket", "stat", "strtod", "strtol", "strtoll", "strtoul", "syscall",
    "unlink", "usleep", "utime", "write", "writev",
} | {s for s, c in NATIVE_LIBC_CONTRACTS.items() if c.errno == 'guest_errno'})
_WIDTH_TOKENS = re.compile(
    r"\b(?:unsigned\s+long|long|size_t|ssize_t|off_t|time_t|clock_t|"
    r"intptr_t|uintptr_t|ptrdiff_t)\b"
)


@dataclass(frozen=True, slots=True)
class Prototype:
    header: str
    return_type: str
    parameters: tuple[tuple[str, str], ...] = ()
    variadic: bool = False
    proof: str = "assignment"

    def declaration(self, symbol: str) -> str:
        arguments = [f"{kind} {name}" for kind, name in self.parameters]
        if self.variadic:
            arguments.append("...")
        return f"{self.return_type} {symbol}({', '.join(arguments) or 'void'})"


@dataclass(frozen=True, slots=True)
class BoundaryImage:
    name: str
    path: Path

    def __post_init__(self) -> None:
        if not self.name or not self.path.is_file():
            raise InputError("SR_BOUNDARY_IMAGE: invalid image specification")


def _catalog() -> dict[str, Prototype]:
    result: dict[str, Prototype] = {}

    def add(header: str, return_type: str, parameters: str, names: str) -> None:
        parsed: tuple[tuple[str, str], ...]
        if not parameters:
            parsed = ()
        else:
            types = tuple(item.strip() for item in parameters.split("|"))
            param_names = tuple(item.strip() for item in names.split("|"))
            if len(types) != len(param_names):
                raise AssertionError((header, return_type, parameters, names))
            parsed = tuple(zip(types, param_names, strict=True))
        for name in param_names if parameters else names.split():
            if name in result:
                raise AssertionError(f"duplicate boundary prototype {name}")
            result[name] = Prototype(header, return_type, parsed)

    def one(header: str, return_type: str, parameters: str, symbol: str,
            *, variadic: bool = False, proof: str = "assignment") -> None:
        types = tuple(item.strip() for item in parameters.split("|") if item.strip())
        parsed = tuple((kind, f"p{index}") for index, kind in enumerate(types))
        result[symbol] = Prototype(header, return_type, parsed, variadic, proof)

    # Android native_app_glue-facing APIs.
    one("android/configuration.h", "AConfiguration *", "", "AConfiguration_new")
    one("android/configuration.h", "void", "AConfiguration *", "AConfiguration_delete")
    one("android/configuration.h", "void", "AConfiguration *|AAssetManager *", "AConfiguration_fromAssetManager")
    for name in (
        "AConfiguration_getMcc AConfiguration_getMnc AConfiguration_getOrientation "
        "AConfiguration_getTouchscreen AConfiguration_getDensity AConfiguration_getKeyboard "
        "AConfiguration_getNavigation AConfiguration_getKeysHidden AConfiguration_getNavHidden "
        "AConfiguration_getScreenSize AConfiguration_getScreenLong AConfiguration_getUiModeType "
        "AConfiguration_getUiModeNight AConfiguration_getSdkVersion"
    ).split():
        one("android/configuration.h", "int32_t", "AConfiguration *", name)
    for name in ("AConfiguration_getLanguage", "AConfiguration_getCountry"):
        one("android/configuration.h", "void", "AConfiguration *|char *", name)
    for name in ("AInputEvent_getType", "AInputEvent_getSource"):
        one("android/input.h", "int32_t", "const AInputEvent *", name)
    for name in ("AKeyEvent_getAction", "AKeyEvent_getKeyCode"):
        one("android/input.h", "int32_t", "const AInputEvent *", name)
    one("android/input.h", "int32_t", "const AInputEvent *", "AMotionEvent_getAction")
    one("android/input.h", "size_t", "const AInputEvent *", "AMotionEvent_getPointerCount")
    one("android/input.h", "int32_t", "const AInputEvent *|size_t", "AMotionEvent_getPointerId")
    for name in ("AMotionEvent_getX", "AMotionEvent_getY"):
        one("android/input.h", "float", "const AInputEvent *|size_t", name)
    one("android/input.h", "float", "const AInputEvent *|int32_t|size_t", "AMotionEvent_getAxisValue")
    one("android/input.h", "void", "AInputQueue *|ALooper *|int|ALooper_callbackFunc|void *", "AInputQueue_attachLooper")
    one("android/input.h", "void", "AInputQueue *", "AInputQueue_detachLooper")
    one("android/input.h", "int32_t", "AInputQueue *|AInputEvent **", "AInputQueue_getEvent")
    one("android/input.h", "int32_t", "AInputQueue *|AInputEvent *", "AInputQueue_preDispatchEvent")
    one("android/input.h", "void", "AInputQueue *|AInputEvent *|int", "AInputQueue_finishEvent")
    one("android/looper.h", "ALooper *", "int", "ALooper_prepare")
    one("android/looper.h", "int", "ALooper *|int|int|int|ALooper_callbackFunc|void *", "ALooper_addFd")
    one("android/looper.h", "int", "int|int *|int *|void **", "ALooper_pollAll")
    one("android/native_activity.h", "void", "ANativeActivity *", "ANativeActivity_finish")
    for name in ("ANativeWindow_getWidth", "ANativeWindow_getHeight"):
        one("android/native_window.h", "int32_t", "ANativeWindow *", name)
    one("android/native_window.h", "int32_t", "ANativeWindow *|int32_t|int32_t|int32_t", "ANativeWindow_setBuffersGeometry")
    one("android/storage_manager.h", "AStorageManager *", "", "AStorageManager_new")
    one("android/storage_manager.h", "void", "AStorageManager *", "AStorageManager_delete")
    one("android/storage_manager.h", "void", "AStorageManager *|const char *|const char *|AStorageManager_obbCallbackFunc|void *", "AStorageManager_mountObb")
    one("android/storage_manager.h", "void", "AStorageManager *|const char *|int|AStorageManager_obbCallbackFunc|void *", "AStorageManager_unmountObb")
    one("android/storage_manager.h", "int", "AStorageManager *|const char *", "AStorageManager_isObbMounted")
    one("android/storage_manager.h", "const char *", "AStorageManager *|const char *", "AStorageManager_getMountedObbPath")
    one("android/log.h", "int", "int|const char *|const char *", "__android_log_print", variadic=True)
    one("android/log.h", "int", "int|const char *|const char *", "__android_log_write")

    # EGL 1.4 and GLES2.  EGL's pointer-valued tokens are handles, never guest pointers.
    egl = "EGL/egl.h"
    one(egl, "EGLDisplay", "EGLNativeDisplayType", "eglGetDisplay")
    one(egl, "EGLBoolean", "EGLDisplay|EGLint *|EGLint *", "eglInitialize")
    one(egl, "EGLBoolean", "EGLDisplay|EGLConfig *|EGLint|EGLint *", "eglGetConfigs")
    one(egl, "EGLBoolean", "EGLDisplay|EGLConfig|EGLint|EGLint *", "eglGetConfigAttrib")
    one(egl, "EGLSurface", "EGLDisplay|EGLConfig|EGLNativeWindowType|const EGLint *", "eglCreateWindowSurface")
    one(egl, "EGLContext", "EGLDisplay|EGLConfig|EGLContext|const EGLint *", "eglCreateContext")
    one(egl, "EGLBoolean", "EGLDisplay|EGLSurface|EGLSurface|EGLContext", "eglMakeCurrent")
    one(egl, "EGLBoolean", "EGLDisplay|EGLSurface|EGLint|EGLint *", "eglQuerySurface")
    for symbol, target in (("eglDestroyContext", "EGLContext"), ("eglDestroySurface", "EGLSurface")):
        one(egl, "EGLBoolean", f"EGLDisplay|{target}", symbol)
    one(egl, "EGLBoolean", "EGLDisplay|EGLSurface", "eglSwapBuffers")
    one(egl, "EGLBoolean", "EGLDisplay", "eglTerminate")

    gl = "GLES2/gl2.h"
    for name in "glActiveTexture glBlendEquation glClear glCompileShader glCullFace glDepthFunc glDisable glEnable glEnableVertexAttribArray glGenerateMipmap glLinkProgram glUseProgram".split():
        one(gl, "void", "GLenum" if name not in {"glCompileShader", "glLinkProgram", "glUseProgram", "glEnableVertexAttribArray"} else "GLuint", name)
    for name in "glBindBuffer glBindFramebuffer glBindRenderbuffer glBindTexture".split():
        one(gl, "void", "GLenum|GLuint", name)
    one(gl, "void", "GLuint|GLuint", "glAttachShader")
    one(gl, "void", "GLenum|GLenum", "glBlendFunc")
    one(gl, "void", "GLenum|GLsizeiptr|const void *|GLenum", "glBufferData")
    one(gl, "void", "GLenum|GLintptr|GLsizeiptr|const void *", "glBufferSubData")
    one(gl, "void", "GLfloat|GLfloat|GLfloat|GLfloat", "glClearColor")
    one(gl, "void", "GLenum|GLint|GLenum|GLsizei|GLsizei|GLint|GLsizei|const void *", "glCompressedTexImage2D")
    one(gl, "GLuint", "", "glCreateProgram")
    one(gl, "GLuint", "GLenum", "glCreateShader")
    for name in "glGenBuffers glGenFramebuffers glGenRenderbuffers glGenTextures".split():
        one(gl, "void", "GLsizei|GLuint *", name)
    for name in "glDeleteBuffers glDeleteFramebuffers glDeleteRenderbuffers glDeleteTextures".split():
        one(gl, "void", "GLsizei|const GLuint *", name)
    for name in ("glDeleteProgram", "glDeleteShader"):
        one(gl, "void", "GLuint", name)
    one(gl, "void", "GLboolean", "glDepthMask")
    one(gl, "void", "GLenum|GLint|GLsizei", "glDrawArrays")
    one(gl, "void", "GLenum|GLsizei|GLenum|const void *", "glDrawElements")
    one(gl, "void", "GLenum|GLenum|GLenum|GLuint", "glFramebufferRenderbuffer")
    one(gl, "void", "GLenum|GLenum|GLenum|GLuint|GLint", "glFramebufferTexture2D")
    one(gl, "GLint", "GLuint|const GLchar *", "glGetAttribLocation")
    one(gl, "void", "GLenum|GLfloat *", "glGetFloatv")
    one(gl, "void", "GLenum|GLint *", "glGetIntegerv")
    for name in ("glGetProgramInfoLog", "glGetShaderInfoLog"):
        one(gl, "void", "GLuint|GLsizei|GLsizei *|GLchar *", name)
    for name in ("glGetProgramiv", "glGetShaderiv"):
        one(gl, "void", "GLuint|GLenum|GLint *", name)
    one(gl, "GLint", "GLuint|const GLchar *", "glGetUniformLocation")
    one(gl, "void", "GLenum|GLint", "glPixelStorei")
    for symbol, pixels in GL_PIXEL_READBACKS.items():
        one(gl, "void", "|".join(pixels.parameter_types), symbol)
    for symbol, (header, returned, arguments) in GL_OWNED_POINTERS.items():
        one(header, returned, "|".join(arguments), symbol)
    one(gl, "void", "GLenum|GLenum|GLsizei|GLsizei", "glRenderbufferStorage")
    one(gl, "void", "GLint|GLint|GLsizei|GLsizei", "glScissor")
    one(gl, "void", "GLuint|GLsizei|const GLchar *const *|const GLint *", "glShaderSource")
    one(gl, "void", "GLenum|GLint|GLint|GLsizei|GLsizei|GLint|GLenum|GLenum|const void *", "glTexImage2D")
    one(gl, "void", "GLenum|GLint|GLint|GLint|GLsizei|GLsizei|GLenum|GLenum|const void *", "glTexSubImage2D")
    one(gl, "void", "GLenum|GLenum|GLfloat", "glTexParameterf")
    one(gl, "void", "GLenum|GLenum|GLint", "glTexParameteri")
    one(gl, "void", "GLint|GLfloat", "glUniform1f")
    one(gl, "void", "GLint|GLint", "glUniform1i")
    for symbol, array in GL_UNIFORM_ARRAYS.items():
        one(gl, "void", "|".join(array.parameter_types), symbol)
    one(gl, "void", "GLuint|GLint|GLenum|GLboolean|GLsizei|const void *", "glVertexAttribPointer")
    one(gl, "void", "GLint|GLint|GLsizei|GLsizei", "glViewport")

    # Pointer-free GLES2 state/query calls use the same checked scalar bridge
    # as existing GLES imports. Signatures are public GLES2 header types;
    # pointer and extension APIs must be admitted by their own contracts.
    for result_type, parameters, symbols in (
        ("void", "GLfloat|GLfloat|GLfloat|GLfloat", "glBlendColor"),
        ("void", "GLenum|GLenum", "glBlendEquationSeparate"),
        ("void", "GLenum|GLenum|GLenum|GLenum", "glBlendFuncSeparate glStencilOpSeparate"),
        ("void", "GLfloat", "glClearDepthf"),
        ("void", "GLint", "glClearStencil"),
        ("void", "GLboolean|GLboolean|GLboolean|GLboolean", "glColorMask"),
        ("void", "GLfloat|GLfloat", "glDepthRangef glPolygonOffset"),
        ("void", "GLuint", "glDisableVertexAttribArray glStencilMask"),
        ("void", "", "glFinish"),
        ("void", "GLenum", "glFrontFace"),
        ("GLenum", "", "glGetError"),
        ("void", "GLenum|GLint|GLuint", "glStencilFunc"),
        ("void", "GLenum|GLenum|GLint|GLuint", "glStencilFuncSeparate"),
        ("void", "GLenum|GLenum|GLenum", "glStencilOp"),
    ):
        for symbol in symbols.split():
            one(gl, result_type, parameters, symbol)

    # AArch64 libc has no legacy atomic exports; the marshal runtime owns them.
    for symbol, (_, parameters) in LEGACY_ATOMICS.items():
        one("sys/atomics.h", "int", "|".join(parameters), symbol, proof="guest_assignment")

    # Still exported by Bionic libc but no longer declared in modern math.h.
    # Signatures are checked against the retained fpclassify.cpp definitions.
    for symbol, parameter in (("__isfinitef", "float"), ("__isinff", "float"),
                              ("__isinf", "double")):
        one("math.h", "int", parameter, symbol, proof="bionic_definition")
    for symbol, contract in NATIVE_LIBC_CONTRACTS.items():
        one(contract.header, contract.result, '|'.join(contract.parameters), symbol, proof=contract.proof)
    for symbol, (_, result_type, parameters) in CXX_ALLOCATIONS.items():
        one('new', result_type, '|'.join(parameters), symbol, proof='bionic_definition')

    # Bionic/POSIX declarations.  Types are kept in their public-header spelling
    # so the same proof source tests LP32 and LP64 header views.
    specs = {
        "assert.h": [("void", "const char *|int|const char *|const char *", "__assert2")],
        "errno.h": [("int *", "", "__errno")],
        "stdlib.h": [
            ("void", "", "abort"), ("void", "int", "exit"),
            ("int", "const char *", "atoi"), ("void *", "size_t|size_t", "calloc"),
            ("char *", "const char *", "getenv"),
            ("void", "void *", "free"), ("void *", "size_t", "malloc"),
            ("void *", "void *|size_t", "realloc"),
            ("void", "void *|size_t|size_t|int (*)(const void *, const void *)", "qsort"),
            ("double", "const char *|char **", "strtod"),
            ("long", "const char *|char **|int", "strtol"),
            ("long long", "const char *|char **|int", "strtoll"),
            ("unsigned long", "const char *|char **|int", "strtoul"),
            ("char *", "const char *|char *", "realpath"),
        ],
        "math.h": [
            *( ("double", "double", name) for name in "acos ceil cos exp fabs floor log log10 rint sin sqrt tan trunc".split()),
            *( ("float", "float", name) for name in "acosf asinf atanf ceilf cosf exp2f expf fabsf floorf log10f logf roundf sinf sqrtf tanf truncf".split()),
            *( ("double", "double|double", name) for name in "atan2 fmod pow".split()),
            *( ("float", "float|float", name) for name in "atan2f fmodf powf".split()),
            ("double", "double|int", "ldexp"), ("double", "double|int *", "frexp"),
            ("long", "float", "lrintf"),
        ],
        "string.h": [
            ("void *", "const void *|int|size_t", "memchr"),
            ("int", "const void *|const void *|size_t", "memcmp"),
            ("void *", "void *|const void *|size_t", "memcpy memmove"),
            ("void *", "void *|int|size_t", "memset"),
            ("void *", "const void *|int|size_t", "memrchr"),
            ("void *", "const void *|size_t|const void *|size_t", "memmem"),
            ("char *", "char *|const char *", "strcat strcpy"),
            ("char *", "const char *|int", "strchr strrchr"),
            ("int", "const char *|const char *", "strcmp strcoll"),
            ("char *", "const char *", "strdup"),
            ("char *", "int", "strerror"),
            ("size_t", "char *|const char *|size_t", "strlcat"),
            ("size_t", "const char *", "strlen"),
            ("char *", "char *|const char *|size_t", "strncat strncpy"),
            ("int", "const char *|const char *|size_t", "strncmp"),
            ("char *", "const char *|const char *", "strstr"),
            ("char *", "char *|const char *", "strtok"),
            ("char *", "char *|const char *|char **", "strtok_r"),
            ("size_t", "char *|const char *|size_t", "strxfrm"),
        ],
        "strings.h": [("int", "const char *|const char *", "strcasecmp"),
                      ("int", "const char *|const char *|size_t", "strncasecmp")],
        "stdio.h": [
            ("int", "FILE *", "fclose feof fflush fgetc getc"),
            ("FILE *", "int|const char *", "fdopen"),
            ("char *", "char *|int|FILE *", "fgets"),
            ("FILE *", "const char *|const char *", "fopen"),
            ("int", "int|FILE *", "fputc putc ungetc"),
            ("int", "const char *|FILE *", "fputs"),
            ("size_t", "void *|size_t|size_t|FILE *", "fread"),
            ("int", "FILE *|long|int", "fseek"), ("int", "FILE *|off_t|int", "fseeko"),
            ("long", "FILE *", "ftell"), ("off_t", "FILE *", "ftello"),
            ("size_t", "const void *|size_t|size_t|FILE *", "fwrite"),
            ("int", "const char *", "puts"),
            ("int", "FILE *|char *|size_t|int", "setvbuf"),
            ("wint_t", "FILE *", "getwc"), ("wint_t", "wchar_t|FILE *", "putwc"),
            ("wint_t", "wint_t|FILE *", "ungetwc"),
        ],
        "unistd.h": [
            ("unsigned int", "unsigned int", "alarm"), ("int", "int", "close"),
            ("int", "const char *|uid_t|gid_t", "chown"),
            ("uid_t", "", "geteuid"), ("off_t", "int|off_t|int", "lseek"),
            ("int", "int *", "pipe"), ("ssize_t", "int|void *|size_t", "read"),
            ("int", "useconds_t", "usleep"), ("ssize_t", "int|const void *|size_t", "write"),
            ("long", "long", "syscall"), ("int", "const char *", "unlink"),
        ],
        "fcntl.h": [("int", "const char *|int", "open"), ("int", "int|int", "fcntl")],
        "sys/stat.h": [("int", "const char *|mode_t", "mkdir chmod"),
                       ("int", "int|struct stat *", "fstat"),
                       ("int", "const char *|struct stat *", "stat")],
        "sys/time.h": [("int", "struct timeval *|struct timezone *", "gettimeofday")],
        "time.h": [("double", "time_t|time_t", "difftime"),
                   ("int", "clockid_t|struct timespec *", "clock_gettime"),
                   ("struct tm *", "const time_t *|struct tm *", "gmtime_r"),
                   ("time_t", "time_t *", "time"),
                   ("size_t", "char *|size_t|const char *|const struct tm *", "strftime")],
        "pthread.h": [
            ("int", "pthread_attr_t *", "pthread_attr_init pthread_attr_destroy"),
            ("int", "pthread_attr_t *|int", "pthread_attr_setdetachstate"),
            ("int", "pthread_attr_t *|size_t", "pthread_attr_setstacksize"),
            ("int", "pthread_cond_t *", "pthread_cond_broadcast pthread_cond_destroy pthread_cond_signal"),
            ("int", "pthread_cond_t *|const pthread_condattr_t *", "pthread_cond_init"),
            ("int", "pthread_cond_t *|pthread_mutex_t *", "pthread_cond_wait"),
            ("int", "pthread_cond_t *|pthread_mutex_t *|const struct timespec *", "pthread_cond_timedwait"),
            ("int", "pthread_t *|const pthread_attr_t *|void *(*)(void *)|void *", "pthread_create"),
            ("void *", "pthread_key_t", "pthread_getspecific"),
            ("int", "pthread_t|void **", "pthread_join"),
            ("int", "pthread_key_t *|void (*)(void *)", "pthread_key_create"),
            ("int", "pthread_key_t", "pthread_key_delete"),
            ("int", "pthread_t|int", "pthread_kill"),
            ("int", "pthread_mutex_t *", "pthread_mutex_destroy pthread_mutex_lock pthread_mutex_trylock pthread_mutex_unlock"),
            ("int", "pthread_mutex_t *|const pthread_mutexattr_t *", "pthread_mutex_init"),
            ("int", "pthread_mutexattr_t *", "pthread_mutexattr_init"),
            ("int", "pthread_mutexattr_t *|int", "pthread_mutexattr_settype"),
            ("int", "pthread_once_t *|void (*)(void)", "pthread_once"),
            ("pthread_t", "", "pthread_self"),
            ("int", "pthread_key_t|const void *", "pthread_setspecific"),
        ],
        "signal.h": [("int", "int", "raise"),
                     ("int", "int|const struct sigaction *|struct sigaction *", "sigaction")],
        "setjmp.h": [("void", "sigjmp_buf|int", "siglongjmp")],
        "semaphore.h": [("int", "sem_t *", "sem_destroy sem_post sem_wait"),
                        ("int", "sem_t *|int|unsigned int", "sem_init")],
        "sys/socket.h": [
            ("int", "int|struct sockaddr *|socklen_t *", "accept"),
            ("int", "int|const struct sockaddr *|socklen_t", "bind connect"),
            ("int", "int|int", "listen"),
            ("int", "int|struct sockaddr *|socklen_t *", "getpeername getsockname"),
            ("int", "int|int|int|void *|socklen_t *", "getsockopt"),
            ("int", "int|int|int|const void *|socklen_t", "setsockopt"),
            ("ssize_t", "int|void *|size_t|int", "recv"),
            ("ssize_t", "int|struct msghdr *|int", "recvmsg"),
            ("ssize_t", "int|const void *|size_t|int", "send"),
            ("ssize_t", "int|const struct msghdr *|int", "sendmsg"),
            ("int", "int|int|int", "socket"),
        ],
        "arpa/inet.h": [("int", "const char *|struct in_addr *", "inet_aton"),
                        ("in_addr_t", "const char *", "inet_addr"),
                        ("char *", "struct in_addr", "inet_ntoa")],
        "netdb.h": [("void", "struct addrinfo *", "freeaddrinfo"),
                    ("int", "const char *|const char *|const struct addrinfo *|struct addrinfo **", "getaddrinfo"),
                    ("struct hostent *", "const void *|socklen_t|int", "gethostbyaddr"),
                    ("struct hostent *", "const char *", "gethostbyname")],
        "poll.h": [("int", "struct pollfd *|nfds_t|int", "poll")],
        "sys/select.h": [("int", "int|fd_set *|fd_set *|fd_set *|struct timeval *", "select")],
        "sys/ioctl.h": [("int", "int|int", "ioctl")],
        "sys/uio.h": [("ssize_t", "int|const struct iovec *|int", "writev")],
        "dlfcn.h": [("void *", "const char *|int", "dlopen"), ("int", "void *", "dlclose"),
                    ("void *", "void *|const char *", "dlsym")],
        "libgen.h": [("char *", "const char *", "basename")],
        "sys/cdefs.h": [("void", "", "__stack_chk_fail")],
        "ctype.h": [("int", "int", "isalnum isalpha isspace tolower")],
        "wchar.h": [
            ("wint_t", "int", "btowc"), ("int", "wint_t", "wctob"),
            ("size_t", "wchar_t *|const char *|size_t|mbstate_t *", "mbrtowc"),
            ("size_t", "char *|wchar_t|mbstate_t *", "wcrtomb"),
            ("int", "const wchar_t *|const wchar_t *", "wcscoll"),
            ("size_t", "wchar_t *|size_t|const wchar_t *|const struct tm *", "wcsftime"),
            ("size_t", "const wchar_t *", "wcslen"),
            ("size_t", "wchar_t *|const wchar_t *|size_t", "wcsxfrm"),
            ("wchar_t *", "const wchar_t *|wchar_t|size_t", "wmemchr"),
            ("int", "const wchar_t *|const wchar_t *|size_t", "wmemcmp"),
            ("wchar_t *", "wchar_t *|const wchar_t *|size_t", "wmemcpy wmemmove"),
            ("wchar_t *", "wchar_t *|wchar_t|size_t", "wmemset"),
        ],
        "wctype.h": [("int", "wint_t|wctype_t", "iswctype"),
                     ("int", "wint_t", "iswalnum iswalpha iswdigit iswspace iswupper iswxdigit"),
                     ("wint_t", "wint_t", "towlower towupper"),
                     ("wctype_t", "const char *", "wctype")],
        "locale.h": [("char *", "int|const char *", "setlocale")],
        "pwd.h": [("struct passwd *", "uid_t", "getpwuid")],
        "utime.h": [("int", "const char *|const struct utimbuf *", "utime")],
    }
    variadic = {"open", "fcntl", "ioctl", "syscall"}
    for header, rows in specs.items():
        for return_type, parameters, symbols in rows:
            for symbol in symbols.split():
                one(header, return_type, parameters, symbol, variadic=symbol in variadic)
    # Varargs stdio declarations cannot be represented in the grouped table.
    for symbol, return_type, parameters in (
        ("printf", "int", "const char *"), ("fprintf", "int", "FILE *|const char *"),
        ("sprintf", "int", "char *|const char *"),
        ("snprintf", "int", "char *|size_t|const char *"),
        ("sscanf", "int", "const char *|const char *"),
    ):
        one("stdio.h", return_type, parameters, symbol, variadic=True)
    one("stdio.h", "int", "char *|const char *|va_list", "vsprintf")
    one("stdio.h", "int", "char *|size_t|const char *|va_list", "vsnprintf")
    one("stdio.h", "int", "FILE *|const char *", "fprintf", variadic=True)
    one("string.h", "int", "int|char *|size_t", "strerror_r")
    one("stdio.h", "int", "const char *", "remove")
    one("stdio.h", "int", "const char *|const char *", "rename")
    one("stdio.h", "int", "FILE *|char *|int|size_t", "setvbuf")
    one("stdio.h", "int", "const char *", "printf", variadic=True)
    one("setjmp.h", "int", "sigjmp_buf|int", "sigsetjmp", proof="macro")
    return result


PROTOTYPES: Final = _catalog()


def _dynamic_symbols(path: Path) -> tuple[set[str], set[str], set[str]]:
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_ARM":
            raise InputError(f"SR_BOUNDARY_ELF: expected little-endian ELF32 ARM: {path}")
        dynamic = elf.get_section_by_name(".dynsym")
        if dynamic is None:
            raise InputError(f"SR_BOUNDARY_ELF: missing .dynsym: {path}")
        imports: set[str] = set()
        weak: set[str] = set()
        exports: set[str] = set()
        for symbol in dynamic.iter_symbols():
            name = symbol.name
            if not name:
                continue
            if symbol["st_shndx"] == "SHN_UNDEF":
                if name in NEW_DATA_SIZES and (
                    symbol["st_info"]["type"] not in {"STT_OBJECT", "STT_NOTYPE"}
                    or symbol["st_size"] not in (0, NEW_DATA_SIZES[name])
                ):
                    raise InputError("SR_BOUNDARY_DATA: incompatible LP32 object: " + name)
                imports.add(name)
                if symbol["st_info"]["bind"] == "STB_WEAK":
                    weak.add(name)
            elif symbol["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"}:
                exports.add(name)
        return imports, weak, exports


def _parameter_class(symbol: str, index: int, c_type: str, name: str) -> str:
    if c_type == 'z_streamp':
        return 'struct(z_stream32)'
    if c_type == 'gzFile':
        return 'handle(gzFile)'
    if symbol in {'compress', 'uncompress'}:
        if index == 0: return 'gptr(inout,bytes_length_slot1)'
        if index == 1: return 'gptr(inout,ulong32)'
        if index == 2: return 'gptr(in,bytes_arg3)'
    if symbol == 'crc32' and index == 1:
        return 'gptr(in,bytes_arg2_optional)'
    if symbol == 'gzgets' and index == 1:
        return 'gptr(inout,bytes_arg2)'
    if symbol in ('_ZdlPv', '_ZdaPv') and index == 0:
        return 'gptr(opaque,guest_heap_object)'
    if symbol == 'sigprocmask' and index > 0:
        return 'gptr(in,sigset32)' if index == 1 else 'gptr(out,sigset32)'
    if symbol == 'bsd_signal' and index == 1:
        return 'gfnptr(signal_handler32)'
    normalized = " ".join(c_type.replace("*", " * ").split())
    if symbol == '_fgetwln' and index == 1:
        return 'gptr(out,size32)'
    if symbol == '_fparseln':
        if index == 1: return 'gptr(out,size32_optional)'
        if index == 2: return 'gptr(inout,size32_optional)'
        if index == 3: return 'gptr(in,delimiter3_optional)'
    if symbol == 'pthread_exit' and index == 0:
        return 'gptr(opaque,thread_result32)'
    if symbol in {'gmtime', 'localtime', 'localtime_r'}:
        return 'gptr(in,time32)' if index == 0 else 'gptr(out,tm32)'
    if symbol == 'mktime':
        return 'gptr(inout,tm32)'
    if symbol == 'utimes' and index == 1:
        return 'gptr(in,timeval32_pair)'
    if symbol == '__system_property_get' and index == 1:
        return 'gptr(out,property_value92)'
    if symbol in {'sysinfo', 'uname'} and index == 0:
        return 'gptr(out,sysinfo32)' if symbol == 'sysinfo' else 'gptr(out,utsname32)'
    if symbol in {'recvfrom', 'sendto'}:
        if index == 1:
            return 'gptr(out,bytes_arg2)' if symbol == 'recvfrom' else 'gptr(in,bytes_arg2)'
        if index == 4:
            return 'gptr(out,sockaddr_bytes_arg5)' if symbol == 'recvfrom' else 'gptr(in,sockaddr_bytes_arg5)'
        if index == 5 and symbol == 'recvfrom':
            return 'gptr(inout,socklen32)'
    if symbol == 'gethostname' and index == 0:
        return 'gptr(out,bytes_arg1)'
    if normalized == 'DIR *':
        return 'handle(DIR)'
    if normalized in GL_SCALAR_CLASSES:
        return GL_SCALAR_CLASSES[normalized]
    if "(*" in c_type or normalized.endswith("Func") or "callback" in normalized.lower():
        return f"gfnptr({normalized})"
    if normalized in {"float", "GLfloat"}:
        return "f32_softfp"
    if normalized == "double":
        return "f64_softfp"
    if "long long" in normalized or normalized in {"int64_t", "uint64_t", "intmax_t", "uintmax_t"}:
        return "int64_pair"
    opaque = (
        "AConfiguration", "AAssetManager", "AInputQueue", "AInputEvent", "ALooper",
        "ANativeActivity", "ANativeWindow", "AStorageManager", "EGLDisplay", "EGLConfig",
        "EGLSurface", "EGLContext", "EGLNativeDisplayType", "EGLNativeWindowType", "FILE",
    )
    if any(token in normalized for token in opaque):
        return f"handle({normalized.replace('const ', '').replace(' *', '')})"
    struct_families = {
        "struct stat": "stat32", "struct tm": "tm32", "struct addrinfo": "addrinfo32",
        "struct hostent": "hostent32", "struct sockaddr": "sockaddr32",
        "struct msghdr": "msghdr32", "struct timeval": "timeval32",
        "struct timespec": "timespec32", "struct timezone": "timezone32",
        "struct pollfd": "pollfd32", "struct iovec": "iovec32",
        "struct sigaction": "sigaction32", "struct passwd": "passwd32",
        "struct utimbuf": "utimbuf32", "fd_set": "fd_set32",
        "pthread_": "pthread32", "sem_t": "sem32", "mbstate_t": "mbstate32",
        "va_list": "va_list32", "sigjmp_buf": "sigjmp_buf32",
    }
    for token, family in struct_families.items():
        if token in normalized:
            return f"struct({family})"
    if "*" in normalized:
        direction = "in" if "const" in normalized else "inout"
        size_rule = "nul_terminated" if "char" in normalized and normalized.count("*") == 1 else "prototype_object"
        if symbol in {"malloc", "calloc", "realloc", "free"}:
            size_rule = "guest_heap_object"
        return f"gptr({direction},{size_rule})"
    return "int32"


def _return_class(c_type: str) -> str:
    if c_type == 'gzFile':
        return 'handle(gzFile)'
    if c_type == 'sighandler_t':
        return 'gfnptr(signal_handler32)'
    normalized = " ".join(c_type.replace("*", " * ").split())
    if normalized == 'DIR *':
        return 'handle(DIR)'
    if normalized in GL_SCALAR_CLASSES:
        return GL_SCALAR_CLASSES[normalized]
    if normalized == "void":
        return "void"
    if normalized in {"float", "GLfloat"}:
        return "f32_softfp"
    if normalized == "double":
        return "f64_softfp"
    if "long long" in normalized or normalized in {"int64_t", "uint64_t", "intmax_t", "uintmax_t"}:
        return "int64_pair"
    if any(token in normalized for token in (
        "AConfiguration", "ALooper", "AStorageManager", "EGLDisplay", "EGLConfig",
        "EGLSurface", "EGLContext", "FILE", "hostent", "passwd",
    )):
        return f"handle({normalized.replace('const ', '').replace(' *', '')})"
    if "*" in normalized:
        return "gptr(out,returned_object)"
    return "int32"


def _boundary_class(symbol: str, prototype: Prototype) -> str:
    if symbol in GL_OWNED_POINTERS or symbol in LEGACY_ATOMICS or symbol in NATIVE_LIBC_CONTRACTS or symbol in CXX_ALLOCATIONS:
        return "HLE_MARSHAL"
    if symbol in _INLINE:
        return "INLINE"
    if symbol in _NATIVE or prototype.variadic:
        return "HLE_NATIVE"
    classes = [_parameter_class(symbol, index, kind, name)
               for index, (kind, name) in enumerate(prototype.parameters)]
    if any(item.startswith(("handle(", "struct(", "gfnptr(")) for item in classes):
        return "HLE_MARSHAL"
    return "HLE_DIRECT"


def _import_entry(symbol: str, importers: Sequence[str], boundary_class: str,
                  prototype: Prototype | None, *, target_image: str | None = None,
                  deferred_trap: str | None = None) -> dict[str, Any]:
    if prototype is None:
        declaration = f"guest ABI declaration for {symbol}"
        parameters: list[dict[str, str]] = []
        return_class = "guest_abi"
        header = None
        width_sensitive = False
        width_rule = None
        proof = "guest_only"
    else:
        declaration = prototype.declaration(symbol)
        parameters = [
            {"name": name, "class": _parameter_class(symbol, index, kind, name)}
            for index, (kind, name) in enumerate(prototype.parameters)
        ]
        if prototype.variadic:
            format_index = next((index for index, (_, name) in enumerate(prototype.parameters)
                                 if "format" in name or index == len(prototype.parameters) - 1), 0)
            parameters.append({"name": "varargs", "class": f"varargs(c_format_arg_{format_index})"})
        return_class = _return_class(prototype.return_type)
        header = prototype.header
        width_sensitive = bool(_WIDTH_TOKENS.search(declaration))
        width_rule = (
            "interpret guest values with Android armeabi-v7a LP32 widths; range-check and "
            "convert explicitly at the AArch64 host boundary"
            if width_sensitive else None
        )
        proof = prototype.proof
    return {
        "key": f"import:{symbol}",
        "kind": "import",
        "symbol": symbol,
        "images": sorted(importers),
        "prototype": declaration,
        "prototype_header": header,
        "prototype_proof": proof,
        "parameters": parameters,
        "return_class": return_class,
        "boundary_class": boundary_class,
        "target_image": target_image,
        "width_sensitive": width_sensitive,
        "width_rule": width_rule,
        "errno": "guest_errno" if symbol in _ERRNO else "preserve",
        "thread_affinity": (
            "calling_GL_context_thread" if symbol.startswith(("gl", "egl")) else
            "calling_looper_thread" if symbol.startswith(("ALooper", "AInput")) else
            "any_guest_thread"
        ),
        "deferred_trap": deferred_trap,
    }


def _reverse_entries() -> list[dict[str, Any]]:
    def entry(kind: str, symbol: str, prototype: str, parameters: Sequence[str],
              result: str = "void", affinity: str = "host_callback_thread") -> dict[str, Any]:
        return {
            "key": f"{kind}:{symbol}", "kind": kind, "symbol": symbol,
            "images": [], "prototype": prototype, "prototype_header": None,
            "prototype_proof": "generated_reverse_thunk", "parameters": [
                {"name": f"p{index}", "class": item} for index, item in enumerate(parameters)
            ], "return_class": result, "boundary_class": kind.upper(),
            "target_image": None, "width_sensitive": "size_t" in prototype,
            "width_rule": (
                "marshal size_t from the LP64 host to a checked 32-bit guest value"
                if "size_t" in prototype else None
            ), "errno": "preserve", "thread_affinity": affinity,
            "deferred_trap": None,
        }
    records = [
        entry("export", "ANativeActivity_onCreate",
              "void ANativeActivity_onCreate(ANativeActivity *, void *, size_t)",
              ("handle(ANativeActivity)", "gptr(in,saved_state_size)", "int32"),
              affinity="Android_activity_thread"),
        entry("export", "Java_org_fmod_FMODAudioDevice_fmodGetInfo",
              "jint Java_org_fmod_FMODAudioDevice_fmodGetInfo(JNIEnv *, jobject, jint)",
              ("handle(JNIEnv)", "handle(jobject)", "int32"), "int32", "JNI_calling_thread"),
        entry("export", "Java_org_fmod_FMODAudioDevice_fmodProcess",
              "jint Java_org_fmod_FMODAudioDevice_fmodProcess(JNIEnv *, jobject, jobject)",
              ("handle(JNIEnv)", "handle(jobject)", "handle(jobject)"), "int32", "JNI_calling_thread"),
        entry("callback", "ALooper_callbackFunc", "int callback(int, int, void *)",
              ("int32", "int32", "gptr(inout,callback_data)"), "int32", "looper_thread"),
        entry("callback", "AStorageManager_obbCallbackFunc", "void callback(const char *, int, void *)",
              ("gptr(in,nul_terminated)", "int32", "gptr(inout,callback_data)")),
        entry("callback", "pthread_start", "void *callback(void *)",
              ("gptr(inout,callback_data)",), "gptr(out,thread_result)"),
        entry("callback", "pthread_key_destructor", "void callback(void *)",
              ("gptr(inout,thread_specific_value)",)),
        entry("callback", "qsort_comparator", "int callback(const void *, const void *)",
              ("gptr(in,array_element)", "gptr(in,array_element)"), "int32"),
        entry("callback", "signal_handler", "void callback(int)", ("int32",)),
        entry("callback", "pthread_once_init", "void callback(void)", ()),
        entry("callback", "FMOD_CHANNEL_CALLBACK", "int callback(void *, int, void *, void *)",
              ("gptr(inout,fmod_channel)", "int32", "gptr(inout,fmod_arg1)",
               "gptr(inout,fmod_arg2)"), "int32"),
    ]
    activity = (
        "onStart onResume onSaveInstanceState onPause onStop onDestroy onWindowFocusChanged "
        "onNativeWindowCreated onNativeWindowResized onNativeWindowRedrawNeeded "
        "onNativeWindowDestroyed onInputQueueCreated onInputQueueDestroyed "
        "onContentRectChanged onConfigurationChanged onLowMemory"
    ).split()
    for name in activity:
        records.append(entry("callback", f"ANativeActivityCallbacks.{name}",
                             f"void {name}(ANativeActivity *, ...)",
                             ("handle(ANativeActivity)", "varargs(activity_callback_contract)"),
                             affinity="Android_activity_thread"))
    return records


def _classify_boundary_imports(images: Sequence[BoundaryImage]):
    """Shared survey/construction policy; surveys retain undeclared imports."""
    if not images:
        raise InputError("SR_BOUNDARY_LEDGER: at least one image is required")
    if len({item.name for item in images}) != len(images):
        raise InputError("SR_BOUNDARY_LEDGER: duplicate image name")
    inventories = {item.name: _dynamic_symbols(item.path) for item in images}
    exporters: dict[str, list[str]] = defaultdict(list)
    for image, (_, _, exports) in inventories.items():
        for symbol in exports:
            exporters[symbol].append(image)
    importers: dict[str, list[str]] = defaultdict(list)
    weak: set[str] = set()
    for image, (imports, weak_imports, _) in inventories.items():
        for symbol in imports:
            importers[symbol].append(image)
        weak.update(weak_imports)
    entries: list[dict[str, Any]] = []
    missing_prototypes: list[str] = []
    for symbol in sorted(importers):
        other_exporters = sorted(set(exporters.get(symbol, ())) - set(importers[symbol]))
        # These weak imports are absent in the original Android runtime
        # contract.  A definition in a later-loaded product DSO must not turn
        # them into an eager G2G binding: that DSO is not in the importer's
        # lookup scope when its relocations are applied.  C2 independently
        # verifies that the device loader also leaves each one unresolved.
        if symbol in _WEAK_ABSENT and symbol in weak:
            entries.append(_import_entry(symbol, importers[symbol], "WEAK_ABSENT", None))
        elif len(other_exporters) == 1:
            entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                         target_image=other_exporters[0]))
        elif symbol in _OPTIONAL_CXX_HOOKS and symbol in weak and not other_exporters:
            # Every importer must be weak. A weak use in one image must never
            # erase a different image's required, strong import.
            if all(symbol in inventories[image][1] for image in importers[symbol]):
                entries.append(_import_entry(symbol, importers[symbol], "WEAK_ABSENT", None))
            else:
                entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                             target_image="sr_guest_support"))
        elif symbol in _DATA_SYMBOLS:
            entries.append(_import_entry(symbol, importers[symbol], "DATA", None))
        elif symbol.startswith(_SUPPORT_PREFIXES) or symbol in _SUPPORT_EXACT:
            entries.append(_import_entry(symbol, importers[symbol], "G2G", None,
                                         target_image="sr_guest_support"))
        else:
            prototype = PROTOTYPES.get(symbol)
            if prototype is None:
                missing_prototypes.append(symbol)
                continue
            entries.append(_import_entry(symbol, importers[symbol],
                                         _boundary_class(symbol, prototype), prototype))
    return inventories, entries, missing_prototypes, importers


def survey_boundary_imports(images: Sequence[BoundaryImage]) -> dict[str, Any]:
    """Account for every import without constructing or qualifying a link kit.

    An unknown symbol is survey data. It is never supplied to the linker as a
    guessed callable or silently converted to a success or trap declaration.
    """
    inventories, entries, missing, importers = _classify_boundary_imports(images)
    records = [dict(symbol=row['symbol'], images=row['images'],
                    category=row['boundary_class'], status='DECLARED') for row in entries]
    records.extend(dict(symbol=name, images=sorted(importers[name]),
                        category='UNDECLARED', status='PROTOTYPE_REQUIRED') for name in missing)
    records.sort(key=lambda row: row['symbol'])
    counts = Counter(row['category'] for row in records)
    return dict(schema='armport_sr_boundary_survey_v1', decision='ACCOUNTED',
                total_imports=len(records), accounted_imports=len(records),
                undeclared_imports=len(missing), category_counts=dict(sorted(counts.items())),
                per_image={name: len(imports) for name, (imports, _, _) in sorted(inventories.items())},
                records=records, qualification='NOT_RUN')


def build_boundary_ledger(images: Sequence[BoundaryImage], *, guest_api: int = 15,
                          host_api: int = 24) -> dict[str, Any]:
    """Classify every dynamic import and add the product reverse boundaries."""

    if guest_api <= 0 or host_api < 21:
        raise InputError("SR_BOUNDARY_LEDGER: Android API levels are invalid")
    inventories, entries, missing_prototypes, _ = _classify_boundary_imports(images)
    if missing_prototypes:
        sample = ", ".join(missing_prototypes[:8])
        raise InputError(
            f"SR_BOUNDARY_PROTOTYPE_MISSING: {len(missing_prototypes)} symbols; {sample}"
        )
    entries.extend(_reverse_entries())
    entries.sort(key=lambda item: item["key"])
    source_records = [
        {"name": item.name, "imports": len(inventories[item.name][0]),
         "dynamic_exports": len(inventories[item.name][2]),
         "source_sha256": _file_sha256(item.path)}
        for item in sorted(images, key=lambda value: value.name)
    ]
    body: dict[str, Any] = {
        "schema": SR_BOUNDARY_SCHEMA,
        "schema_version": SR_BOUNDARY_SCHEMA_VERSION,
        "sr_contract_id": SR_CONTRACT_ID,
        "android_api": {"guest": guest_api, "host": host_api, "ndk": "r23"},
        "sources": source_records,
        "entries": entries,
        # SR-C2 consumes this compatibility projection.  Detailed thunk
        # semantics remain authoritative in entries; this section only binds
        # prelink classes and stable guest boundary addresses.
        "bindings": _image_bindings(entries),
    }
    body["summary"] = _summary(body)
    body["boundary_ledger_id"] = stable_digest(body)
    validate_boundary_ledger(body, expected_images=images)
    return body


def _summary(ledger: Mapping[str, Any]) -> dict[str, Any]:
    entries = ledger.get("entries", ())
    classes = Counter(item["boundary_class"] for item in entries)
    kinds = Counter(item["kind"] for item in entries)
    proof = Counter(item["prototype_proof"] for item in entries)
    return {
        "entries": len(entries), "kind_counts": dict(sorted(kinds.items())),
        "class_counts": dict(sorted(classes.items())),
        "prototype_proof_counts": dict(sorted(proof.items())),
        "width_sensitive": sum(bool(item["width_sensitive"]) for item in entries),
        "struct_or_handle": sum(
            any(param["class"].startswith(("struct(", "handle("))
                for param in item["parameters"]) for item in entries
        ),
        "import_unimplemented": classes.get("IMPORT_UNIMPLEMENTED", 0),
    }


def _image_bindings(entries: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    imports = [item for item in entries if item["kind"] == "import"]
    callable_symbols = sorted(
        item["symbol"] for item in imports
        if item["boundary_class"] not in {"G2G", "DATA", "WEAK_ABSENT"}
    )
    address = 0x0001_0000
    addresses = {symbol: address + index * 8 for index, symbol in enumerate(callable_symbols)}
    address += len(callable_symbols) * 8
    address = (address + 15) & ~15
    # Keep all historical reservations, even for unimported legacy objects.
    # New objects are appended only when imported; old ledger bytes stay exact.
    data_sizes = dict(LEGACY_DATA_SIZES)
    data_sizes.update({name: size for name, size in NEW_DATA_SIZES.items()
                       if any(e['symbol'] == name and e['boundary_class'] == 'DATA' for e in imports)})
    for symbol in [*sorted(LEGACY_DATA_SIZES), *sorted(set(data_sizes)-set(LEGACY_DATA_SIZES))]:
        addresses[symbol] = address
        address += data_sizes[symbol]
        address = (address + 15) & ~15
    bindings = []
    for item in sorted(imports, key=lambda value: value["symbol"]):
        boundary_class = item["boundary_class"]
        if boundary_class == "G2G":
            record = {
                "symbol": item["symbol"], "class": "G2G", "guest_address": 0,
                "target_image": item["target_image"], "target_symbol": item["symbol"],
            }
        elif boundary_class == "DATA":
            record = {
                "symbol": item["symbol"], "class": "DATA",
                "guest_address": addresses[item["symbol"]],
                "size": data_sizes[item["symbol"]], "contents": "",
            }
        elif boundary_class == "WEAK_ABSENT":
            record = {"symbol": item["symbol"], "class": "WEAK_ABSENT", "guest_address": 0}
        else:
            record = {
                "symbol": item["symbol"], "class": "IMPORT",
                "guest_address": addresses[item["symbol"]], "size": 8,
            }
        bindings.append(record)
    return bindings


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def validate_boundary_ledger(ledger: Mapping[str, Any], *,
                             expected_images: Sequence[BoundaryImage] | None = None) -> None:
    if ledger.get("schema") != SR_BOUNDARY_SCHEMA or ledger.get("schema_version") != 1:
        raise InputError("SR_BOUNDARY_LEDGER: invalid schema")
    if ledger.get("sr_contract_id") != SR_CONTRACT_ID:
        raise InputError("SR_BOUNDARY_LEDGER: SR contract identity differs")
    entries = ledger.get("entries")
    if not isinstance(entries, list) or not entries:
        raise InputError("SR_BOUNDARY_LEDGER: entries must be a non-empty list")
    keys: set[str] = set()
    for item in entries:
        if not isinstance(item, Mapping) or not isinstance(item.get("key"), str):
            raise InputError("SR_BOUNDARY_LEDGER: malformed entry")
        if item["key"] in keys:
            raise InputError(f"SR_BOUNDARY_LEDGER: duplicate entry {item['key']}")
        keys.add(item["key"])
        if item.get("boundary_class") not in BOUNDARY_CLASSES:
            raise InputError(f"SR_BOUNDARY_LEDGER: invalid class for {item['key']}")
        if item.get("width_sensitive") and not item.get("width_rule"):
            raise InputError(f"SR_BOUNDARY_LEDGER: missing width rule for {item['key']}")
        parameters = item.get("parameters")
        if not isinstance(parameters, list):
            raise InputError(f"SR_BOUNDARY_LEDGER: parameters missing for {item['key']}")
        for parameter in parameters:
            value = parameter.get("class") if isinstance(parameter, Mapping) else None
            if not isinstance(value, str) or not value.startswith(PARAMETER_CLASSES):
                raise InputError(f"SR_BOUNDARY_LEDGER: invalid parameter class for {item['key']}")
        if item.get('symbol') in NEW_DATA_SIZES and item.get('kind') == 'import':
            if (item.get('boundary_class') not in {'DATA', 'G2G'} or parameters
                    or item.get('prototype_proof') != 'guest_only'
                    or item.get('return_class') != 'guest_abi'):
                raise InputError('SR_BOUNDARY_DATA: data declaration differs')
        if item.get("boundary_class") == "WEAK_ABSENT" and item.get("deferred_trap"):
            raise InputError("SR_BOUNDARY_LEDGER: weak-absent entry may not trap")
    identity = ledger.get("boundary_ledger_id")
    body = {key: copy.deepcopy(value) for key, value in ledger.items()
            if key != "boundary_ledger_id"}
    if identity != stable_digest(body):
        raise InputError("SR_BOUNDARY_LEDGER: artifact identity differs")
    if ledger.get("summary") != _summary(ledger):
        raise InputError("SR_BOUNDARY_LEDGER: summary differs")
    bindings = ledger.get("bindings")
    if not isinstance(bindings, list):
        raise InputError("SR_BOUNDARY_LEDGER: image binding projection is missing")
    import_symbols = {item["symbol"] for item in entries if item["kind"] == "import"}
    if {item.get("symbol") for item in bindings if isinstance(item, Mapping)} != import_symbols:
        raise InputError("SR_BOUNDARY_LEDGER: image binding coverage differs")
    if any(e.get('symbol') in NEW_DATA_SIZES and e.get('boundary_class') == 'DATA' for e in entries):
        expected_data = {b['symbol']: b for b in _image_bindings(entries) if b['class'] == 'DATA'}
        for binding in bindings:
            if (binding.get('symbol') in NEW_DATA_SIZES and binding.get('symbol') in expected_data
                    and binding != expected_data.get(binding['symbol'])):
                raise InputError('SR_BOUNDARY_DATA: LP32 binding differs')
    if expected_images is not None:
        expected = {}
        for image in expected_images:
            imports, _, _ = _dynamic_symbols(image.path)
            expected[image.name] = imports
        observed = {name: set() for name in expected}
        for item in entries:
            if item["kind"] == "import":
                for image in item["images"]:
                    if image in observed:
                        observed[image].add(item["symbol"])
        for image in sorted(expected):
            if expected[image] != observed[image]:
                raise InputError(f"SR_BOUNDARY_LEDGER: import coverage differs for {image}")


def load_boundary_ledger(path: Path) -> dict[str, Any]:
    ledger = read_json(path)
    validate_boundary_ledger(ledger)
    return ledger


def generate_prototype_proof(ledger: Mapping[str, Any]) -> str:
    """Generate the warning-clean C TU compiled for both Android ABI views."""

    validate_boundary_ledger(ledger)
    proof_entries = [item for item in ledger["entries"]
                     if item["kind"] == "import" and item["prototype_proof"] == "assignment"]
    guest_entries = [item for item in ledger["entries"]
                     if item["kind"] == "import" and item["prototype_proof"] == "guest_assignment"]
    headers = sorted({str(item["prototype_header"]) for item in proof_entries})
    extension_headers = "GLES2/gl2ext.h" in headers
    if extension_headers and "GLES2/gl2.h" not in headers:
        headers = sorted([*headers, "GLES2/gl2.h"])
    lines = [
        "/* Generated by armport SR-D1.  Compile as C11 with -Wall -Wextra -Werror. */",
        "#include <stdarg.h>", "#include <stddef.h>", "#include <stdint.h>",
        *(["#define GL_GLEXT_PROTOTYPES 1"] if extension_headers else []),
        *(f"#include <{header}>" for header in headers), "",
    ]
    for index, item in enumerate(proof_entries):
        prototype = PROTOTYPES[item["symbol"]]
        arguments = [kind for kind, _ in prototype.parameters]
        if prototype.variadic:
            arguments.append("...")
        signature = ", ".join(arguments) or "void"
        lines.append(f"typedef {prototype.return_type} (*sr_boundary_type_{index})({signature});")
        lines.append(
            f"static sr_boundary_type_{index} const sr_boundary_proof_{index} "
            f"__attribute__((used)) = &{item['symbol']};"
        )
    lines.extend(("", f"enum {{ sr_boundary_proof_count = {len(proof_entries)} }};", ""))
    if guest_entries:
        # ARM-only compatibility exports have a real source declaration but
        # no host libc equivalent. Prove that declaration in the guest header
        # view; host execution is checked against the independent source body.
        lines += ['#if defined(__arm__)',
                  *(f'#include <{header}>' for header in sorted({str(e['prototype_header']) for e in guest_entries}))]
        for index, item in enumerate(guest_entries):
            prototype = PROTOTYPES[item['symbol']]
            signature = ', '.join(kind for kind, _ in prototype.parameters) or 'void'
            lines += [f'typedef {prototype.return_type} (*sr_boundary_guest_type_{index})({signature});',
                      f'static sr_boundary_guest_type_{index} const sr_boundary_guest_proof_{index} '
                      f'__attribute__((used)) = &{item["symbol"]};']
        lines += [f'enum {{ sr_boundary_guest_proof_count = {len(guest_entries)} }};', '#endif', '']
    return "\n".join(lines)


def compile_prototype_proof(source: Path, *, guest_compiler: Path,
                            host_compiler: Path, guest_target: str | None = None,
                            host_target: str | None = None,
                            sysroot: Path | None = None) -> dict[str, Any]:
    """Compile the generated TU with the pinned NDK target wrappers.

    The wrapper names carry their Android API levels (for example,
    ``armv7a-linux-androideabi15-clang``).  We compile rather than merely
    preprocess so incompatible function-pointer assignments are diagnostics.
    """

    if not source.is_file():
        raise InputError("SR_BOUNDARY_PROOF: generated source is missing")
    compilers = {
        "guest_armv7a": (guest_compiler, guest_target),
        "host_aarch64": (host_compiler, host_target),
    }
    for label, (compiler, _) in compilers.items():
        if not compiler.is_file() or not os.access(compiler, os.X_OK):
            raise InputError(f"SR_BOUNDARY_PROOF: {label} compiler is unavailable")
    if sysroot is not None and not sysroot.is_dir():
        raise InputError("SR_BOUNDARY_PROOF: NDK sysroot is unavailable")
    commands: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="armport-sr-boundary-") as temporary:
        root = Path(temporary)
        for label, (compiler, target) in compilers.items():
            output = root / f"{label}.o"
            command = [str(compiler)]
            if target is not None:
                command.append(f"--target={target}")
            if sysroot is not None:
                command.append(f"--sysroot={sysroot}")
            command.extend([
                "-std=c11", "-Wall", "-Wextra", "-Werror",
                "-fno-lax-vector-conversions", "-c", str(source.resolve()),
                "-o", str(output),
            ])
            completed = subprocess.run(command, check=False, capture_output=True, text=True)
            commands.append({
                "target": label,
                "compiler": compiler.name,
                "returncode": completed.returncode,
                "diagnostic": (completed.stderr or completed.stdout).strip()[:2000],
            })
            if completed.returncode != 0:
                raise InputError(
                    f"SR_BOUNDARY_PROOF: {label} compile failed: "
                    f"{commands[-1]['diagnostic']}"
                )
            if not output.is_file() or output.stat().st_size == 0:
                raise InputError(f"SR_BOUNDARY_PROOF: {label} compiler produced no object")
    return {"decision": "PASS", "targets": commands}


def write_boundary_artifacts(images: Sequence[BoundaryImage], ledger_path: Path,
                             proof_path: Path, *, guest_api: int = 15,
                             host_api: int = 24) -> dict[str, Any]:
    ledger = build_boundary_ledger(images, guest_api=guest_api, host_api=host_api)
    write_json(ledger_path, ledger)
    proof_path.parent.mkdir(parents=True, exist_ok=True)
    proof_path.write_text(generate_prototype_proof(ledger), encoding="utf-8")
    return ledger
