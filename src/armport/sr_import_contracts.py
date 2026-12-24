"""Guest import declarations and stable runtime operation assignments."""

from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from .sr_atomic_abi import LEGACY_ATOMICS
from .sr_cxx_abi import CXX_ALLOCATIONS
from .sr_gl_abi import GL_OWNED_POINTERS, GL_PIXEL_READBACKS, GL_UNIFORM_ARRAYS
from .sr_libc_abi import NATIVE_LIBC_CONTRACTS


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
    for name in ("AInputEvent_getType", "AInputEvent_getSource", "AInputEvent_getDeviceId"):
        one("android/input.h", "int32_t", "const AInputEvent *", name)
    for name in ("AKeyEvent_getAction", "AKeyEvent_getKeyCode", "AKeyEvent_getFlags", "AKeyEvent_getScanCode",
                 "AKeyEvent_getMetaState", "AKeyEvent_getRepeatCount", "AMotionEvent_getFlags",
                 "AMotionEvent_getMetaState", "AMotionEvent_getButtonState", "AMotionEvent_getEdgeFlags"):
        one("android/input.h", "int32_t", "const AInputEvent *", name)
    for name in ("AKeyEvent_getDownTime", "AKeyEvent_getEventTime", "AMotionEvent_getDownTime",
                 "AMotionEvent_getEventTime"):
        one("android/input.h", "int64_t", "const AInputEvent *", name)
    for name in ("AMotionEvent_getXOffset", "AMotionEvent_getYOffset", "AMotionEvent_getXPrecision",
                 "AMotionEvent_getYPrecision"):
        one("android/input.h", "float", "const AInputEvent *", name)
    one("android/input.h", "size_t", "const AInputEvent *", "AMotionEvent_getHistorySize")
    one("android/input.h", "int32_t", "const AInputEvent *|size_t", "AMotionEvent_getToolType")
    one("android/input.h", "int64_t", "const AInputEvent *|size_t", "AMotionEvent_getHistoricalEventTime")
    for name in ("RawX", "RawY", "Pressure", "Size", "TouchMajor", "TouchMinor", "ToolMajor", "ToolMinor",
                 "Orientation"):
        one("android/input.h", "float", "const AInputEvent *|size_t", "AMotionEvent_get" + name)
    for name in ("RawX", "RawY", "X", "Y", "Pressure", "Size", "TouchMajor", "TouchMinor", "ToolMajor", "ToolMinor",
                 "Orientation"):
        one("android/input.h", "float", "const AInputEvent *|size_t|size_t", "AMotionEvent_getHistorical" + name)
    one("android/input.h", "float", "const AInputEvent *|int32_t|size_t|size_t", "AMotionEvent_getHistoricalAxisValue")
    one("android/input.h", "int32_t", "AInputQueue *", "AInputQueue_hasEvents")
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
    one("android/looper.h", "ALooper *", "", "ALooper_forThread")
    for name in ("ALooper_wake", "ALooper_acquire", "ALooper_release"):
        one("android/looper.h", "void", "ALooper *", name)
    one("android/looper.h", "int", "ALooper *|int|int|int|ALooper_callbackFunc|void *", "ALooper_addFd")
    one("android/looper.h", "int", "int|int *|int *|void **", "ALooper_pollAll")
    one("android/native_activity.h", "void", "ANativeActivity *", "ANativeActivity_finish")
    for name in ("ANativeWindow_acquire", "ANativeWindow_release"):
        one("android/native_window.h", "void", "ANativeWindow *", name)
    for name in ("ANativeWindow_getWidth", "ANativeWindow_getHeight", "ANativeWindow_getFormat"):
        one("android/native_window.h", "int32_t", "ANativeWindow *", name)
    one("android/native_window.h", "int32_t", "ANativeWindow *|int32_t|int32_t|int32_t", "ANativeWindow_setBuffersGeometry")
    one("android/native_window.h", "int32_t", "ANativeWindow *|void *|void *", "ANativeWindow_lock")
    one("android/native_window.h", "int32_t", "ANativeWindow *", "ANativeWindow_unlockAndPost")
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
    one(egl, "void *", "const char *", "eglGetProcAddress")
    for name in ("eglGetSystemTimeFrequencyNV", "eglGetSystemTimeNV"):
        one("EGL/eglext.h", "uint64_t", "", name)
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

    for result_type, parameters, symbols in (
        ("void", "GLuint|GLuint|const GLchar *", "glBindAttribLocation"),
        ("GLenum", "GLenum", "glCheckFramebufferStatus"),
        ("void", "GLenum|GLint|GLint|GLint|GLint|GLint|GLsizei|GLsizei", "glCopyTexSubImage2D"),
        ("void", "GLuint|GLuint|GLsizei|GLsizei *|GLint *|GLenum *|GLchar *",
         "glGetActiveAttrib glGetActiveUniform"),
        ("void", "GLuint|GLsizei|GLsizei *|GLchar *", "glGetShaderSource"),
        ("void", "GLenum|GLenum", "glHint"),
    ):
        for symbol in symbols.split():
            one(gl, result_type, parameters, symbol)

    # Extensions of that time that games fetch with eglGetProcAddress. Every one
    # is in the NDK's libGLESv2, where the bridge of a name links to it.
    for result_type, parameters, symbols in (
        ("void", "GLenum|GLsizei|const GLenum *", "glDiscardFramebufferEXT"),
        ("void", "GLuint", "glBindVertexArrayOES glFinishFenceNV"),
        ("void", "GLsizei|const GLuint *", "glDeleteVertexArraysOES glDeleteFencesNV"),
        ("void", "GLsizei|GLuint *", "glGenVertexArraysOES glGenFencesNV"),
        ("GLboolean", "GLuint", "glIsVertexArrayOES glIsFenceNV glTestFenceNV"),
        ("void", "GLuint|GLenum", "glSetFenceNV"),
        ("void", "GLuint|GLenum|GLint *", "glGetFenceivNV"),
        ("void", "GLenum|GLsizei|GLenum|GLsizei|GLsizei", "glRenderbufferStorageMultisampleIMG"),
        ("void", "GLenum|GLenum|GLenum|GLuint|GLint|GLsizei", "glFramebufferTexture2DMultisampleIMG"),
        ("void", "GLuint|GLsizei|GLsizei *|GLenum *|void *", "glGetProgramBinaryOES"),
        ("void", "GLuint|GLenum|const void *|GLint", "glProgramBinaryOES"),
        ("void", "GLboolean", "glCoverageMaskNV"),
        ("void", "GLenum", "glCoverageOperationNV"),
        ("void", "GLuint|GLuint|GLuint|GLuint|GLbitfield", "glStartTilingQCOM"),
        ("void", "GLbitfield", "glEndTilingQCOM"),
    ):
        for symbol in symbols.split():
            one("GLES2/gl2ext.h", result_type, parameters, symbol)

    # OpenGL ES 1.1 state, fixed-function arrays and the OES framebuffer
    # extension. Every array argument has a fixed size below 64 bytes.
    for header, result_type, parameters, symbols in (
        ("GLES/gl.h", "void", "GLenum|GLclampf", "glAlphaFunc"),
        ("GLES/gl.h", "void", "GLenum", "glClientActiveTexture glDisableClientState "
                                       "glEnableClientState glMatrixMode glShadeModel"),
        ("GLES/gl.h", "void", "GLfloat|GLfloat|GLfloat|GLfloat", "glColor4f"),
        ("GLES/gl.h", "void", "GLint|GLenum|GLsizei|const void *",
         "glColorPointer glTexCoordPointer glVertexPointer"),
        ("GLES/gl.h", "void", "GLenum|GLsizei|const void *", "glNormalPointer"),
        ("GLES/gl.h", "void", "GLenum|GLfloat", "glFogf glLightModelf"),
        ("GLES/gl.h", "void", "GLenum|const GLfloat *", "glFogfv glLightModelfv"),
        ("GLES/gl.h", "void", "GLenum|GLfixed", "glFogx"),
        ("GLES/gl.h", "void", "GLenum|GLenum|GLfloat", "glLightf glMaterialf glTexEnvf"),
        ("GLES/gl.h", "void", "GLenum|GLenum|const GLfloat *", "glLightfv glMaterialfv glTexEnvfv"),
        ("GLES/gl.h", "void", "", "glLoadIdentity"),
        ("GLES/gl.h", "void", "const GLfloat *", "glLoadMatrixf"),
        ("GLES/gl.h", "void", "GLenum|GLenum|GLint", "glTexEnvi"),
        ("GLES/glext.h", "void", "GLenum|GLuint", "glBindFramebufferOES glBindRenderbufferOES"),
        ("GLES/glext.h", "GLenum", "GLenum", "glCheckFramebufferStatusOES"),
        ("GLES/glext.h", "void", "GLsizei|const GLuint *",
         "glDeleteFramebuffersOES glDeleteRenderbuffersOES"),
        ("GLES/glext.h", "void", "GLsizei|GLuint *", "glGenFramebuffersOES glGenRenderbuffersOES"),
        ("GLES/glext.h", "void", "GLenum|GLenum|GLenum|GLuint", "glFramebufferRenderbufferOES"),
        ("GLES/glext.h", "void", "GLenum|GLenum|GLenum|GLuint|GLint", "glFramebufferTexture2DOES"),
        ("GLES/glext.h", "void", "GLenum", "glGenerateMipmapOES"),
        ("GLES/glext.h", "void", "GLenum|GLenum|GLenum|GLint *",
         "glGetFramebufferAttachmentParameterivOES"),
        ("GLES/glext.h", "void", "GLenum|GLenum|GLsizei|GLsizei", "glRenderbufferStorageOES"),
    ):
        for symbol in symbols.split():
            one(header, result_type, parameters, symbol)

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
            *( ("double", "double", name) for name in "acos asin atan ceil cos cosh exp fabs floor log log10 rint round sin sinh sqrt tan tanh trunc".split()),
            *( ("float", "float", name) for name in "acosf asinf atanf ceilf cosf coshf exp2f expf fabsf floorf log10f logf roundf sinf sinhf sqrtf tanf truncf".split()),
            *( ("double", "double|double", name) for name in "atan2 fmod hypot pow".split()),
            *( ("float", "float|float", name) for name in "atan2f fmodf powf".split()),
            ("double", "double|int", "ldexp"), ("double", "double|int *", "frexp"),
            ("float", "float|float *", "modff"),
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
            ("char *", "const char *|const char *", "strcasestr strpbrk strstr"),
            ("size_t", "char *|const char *|size_t", "strlcpy"),
            ("char *", "char *|const char *", "strtok"),
            ("char *", "char *|const char *|char **", "strtok_r"),
            ("size_t", "char *|const char *|size_t", "strxfrm"),
        ],
        "strings.h": [("int", "const char *|const char *", "strcasecmp"),
                      ("int", "const char *|const char *|size_t", "strncasecmp")],
        "stdio.h": [
            ("int", "FILE *", "fclose feof ferror fflush fgetc getc"),
            ("FILE *", "int|const char *", "fdopen"),
            ("char *", "char *|int|FILE *", "fgets"),
            ("FILE *", "const char *|const char *", "fopen"),
            ("int", "int|FILE *", "fputc putc ungetc"),
            ("int", "const char *|FILE *", "fputs"),
            ("size_t", "void *|size_t|size_t|FILE *", "fread"),
            ("int", "FILE *|long|int", "fseek"), ("int", "FILE *|off_t|int", "fseeko"),
            ("long", "FILE *", "ftell"), ("off_t", "FILE *", "ftello"),
            ("size_t", "const void *|size_t|size_t|FILE *", "fwrite"),
            ("int", "const char *", "puts"), ("int", "int", "putchar"),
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
            ("int", "int|int", "dup2"), ("int", "int", "fsync"), ("uid_t", "", "getuid"),
            ("pid_t", "", "gettid"), ("ssize_t", "const char *|char *|size_t", "readlink"),
            ("int", "const char *|off_t", "truncate"),
            ("int", "int", "dup fchdir fdatasync nice"), ("int", "", "getpagesize"),
            ("void", "", "sync"), ("unsigned int", "unsigned int", "sleep"),
            ("pid_t", "", "getppid getpgrp setsid"), ("pid_t", "pid_t", "getpgid getsid"),
            ("gid_t", "", "getgid getegid"), ("int", "pid_t|pid_t", "setpgid"),
            ("int", "uid_t", "setuid seteuid"), ("int", "gid_t", "setgid setegid"),
            ("int", "uid_t|uid_t", "setreuid"), ("int", "gid_t|gid_t", "setregid"),
            ("int", "uid_t|uid_t|uid_t", "setresuid"), ("int", "gid_t|gid_t|gid_t", "setresgid"),
            ("int", "const char *|const char *", "link symlink"),
            ("int", "const char *|uid_t|gid_t", "lchown"), ("int", "int|uid_t|gid_t", "fchown"),
        ],
        "net/if.h": [("unsigned int", "const char *", "if_nametoindex")],
        "sys/wait.h": [("pid_t", "pid_t|int *|int", "waitpid"), ("pid_t", "int *", "wait")],
        "fcntl.h": [("int", "const char *|int", "open"), ("int", "int|int", "fcntl")],
        "sys/stat.h": [("int", "const char *|mode_t", "mkdir chmod mkfifo"),
                       ("int", "int|mode_t", "fchmod"), ("mode_t", "mode_t", "umask"),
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
        "signal.h": [("int", "int", "raise"), ("int", "pid_t|int", "kill"),
                     ("int", "int|const struct sigaction *|struct sigaction *", "sigaction")],
        "setjmp.h": [("void", "sigjmp_buf|int", "siglongjmp"), ("void", "jmp_buf|int", "longjmp")],
        "semaphore.h": [("int", "sem_t *", "sem_destroy sem_post sem_wait"),
                        ("int", "sem_t *|int|unsigned int", "sem_init")],
        "sys/socket.h": [
            ("int", "int|struct sockaddr *|socklen_t *", "accept"),
            ("int", "int|const struct sockaddr *|socklen_t", "bind connect"),
            ("int", "int|int", "listen shutdown"),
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
        "sys/epoll.h": [("int", "int", "epoll_create"),
                        ("int", "int|int|int|struct epoll_event *", "epoll_ctl"),
                        ("int", "int|struct epoll_event *|int|int", "epoll_wait")],
        "sys/file.h": [("int", "int|int", "flock")],
        "sys/resource.h": [("int", "int|id_t", "getpriority"), ("int", "int|id_t|int", "setpriority")],
        "sched.h": [("int", "int", "sched_get_priority_max sched_get_priority_min")],
        "poll.h": [("int", "struct pollfd *|nfds_t|int", "poll")],
        "sys/select.h": [("int", "int|fd_set *|fd_set *|fd_set *|struct timeval *", "select")],
        "sys/ioctl.h": [("int", "int|int", "ioctl")],
        "sys/uio.h": [("ssize_t", "int|const struct iovec *|int", "writev")],
        "dlfcn.h": [("void *", "const char *|int", "dlopen"), ("int", "void *", "dlclose"),
                    ("void *", "void *|const char *", "dlsym")],
        "libgen.h": [("char *", "const char *", "basename")],
        "sys/cdefs.h": [("void", "", "__stack_chk_fail")],
        "ctype.h": [("int", "int", "isalnum isalpha isspace isxdigit tolower")],
        "wchar.h": [
            ("wint_t", "int", "btowc"), ("int", "wint_t", "wctob"),
            ("size_t", "wchar_t *|const char *|size_t|mbstate_t *", "mbrtowc"),
            ("size_t", "char *|wchar_t|mbstate_t *", "wcrtomb"),
            ("int", "const wchar_t *|const wchar_t *", "wcscoll"),
            ("size_t", "wchar_t *|size_t|const wchar_t *|const struct tm *", "wcsftime"),
            ("size_t", "const wchar_t *", "wcslen"),
            ("int", "const wchar_t *|const wchar_t *", "wcscmp"),
            ("wchar_t *", "wchar_t *|const wchar_t *|size_t", "wcsncpy"),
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
    one("setjmp.h", "int", "jmp_buf", "setjmp", proof="macro")
    return result


_INLINE = frozenset({"sigsetjmp", "setjmp", "_setjmp"})
_GUEST_ERRNO = frozenset({
    "accept", "bind", "calloc", "chmod", "chown", "clock_gettime", "close", "dup", "fchdir", "fchmod",
    "fchown", "fdatasync", "getpgid", "getsid", "if_nametoindex", "lchown", "link", "mkfifo", "nice", "setegid",
    "seteuid", "setgid", "setpgid", "setregid", "setresgid", "setresuid", "setreuid", "setsid", "setuid",
    "symlink", "wait", "waitpid",
    "connect", "dup2", "epoll_create", "epoll_ctl", "epoll_wait", "fcntl", "flock",
    "fopen", "fseeko", "fstat", "fsync", "ftello", "getaddrinfo", "getpeername",
    "getpriority", "getsockname", "getsockopt", "gettimeofday", "ioctl",
    "kill", "listen", "lseek", "malloc", "mkdir", "open", "pipe", "poll", "read",
    "readlink", "realloc", "recv", "recvmsg", "remove", "rename", "select", "sem_init",
    "sem_post", "sem_wait", "send", "sendmsg", "setpriority",
    "setsockopt", "shutdown", "sigaction", "socket", "stat", "strtod", "strtol",
    "strtoll", "strtoul", "syscall", "truncate", "unlink", "usleep", "utime", "write", "writev",
} | {s for s, c in NATIVE_LIBC_CONTRACTS.items() if c.errno == 'guest_errno'})

# These numbers are part of the native runtime ABI.
_HLE_OPERATIONS = {
    "__android_log_print": 1,
    "__errno": 2,
    "calloc": 3,
    "dlclose": 4,
    "dlopen": 5,
    "dlsym": 6,
    "fcntl": 7,
    "fprintf": 8,
    "free": 9,
    "ioctl": 10,
    "malloc": 11,
    "open": 12,
    "printf": 13,
    "pthread_create": 14,
    "realloc": 15,
    "sigaction": 16,
    "siglongjmp": 17,
    "longjmp": 17,
    "snprintf": 18,
    "sprintf": 19,
    "sscanf": 20,
    "syscall": 21,
    "vsnprintf": 22,
    "vsprintf": 23,
    "eglGetProcAddress": 24,
}

_MARSHAL_OPERATIONS: Final = {
    "accept": "SR_MARSHAL_OP_ACCEPT",
    "bind": "SR_MARSHAL_OP_BIND",
    "clock_gettime": "SR_MARSHAL_OP_CLOCK_GETTIME",
    "ANativeWindow_lock": "SR_MARSHAL_OP_ANATIVEWINDOW_LOCK",
    "ANativeWindow_unlockAndPost": "SR_MARSHAL_OP_ANATIVEWINDOW_UNLOCK_AND_POST",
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
}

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
    "strcasestr", "strchr", "strcpy", "strncat", "strncpy", "strpbrk", "strrchr", "strstr", "strtok",
    "strtok_r", "wcsncpy", "wmemchr", "wmemcpy", "wmemmove", "wmemset",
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

_GL_OWNED_OPERATIONS = {
    "glGetString": "SR_MARSHAL_OP_GL_GET_STRING",
    "glMapBufferOES": "SR_MARSHAL_OP_GL_MAP_BUFFER_OES",
    "glUnmapBufferOES": "SR_MARSHAL_OP_GL_UNMAP_BUFFER_OES",
    "glGetBufferPointervOES": "SR_MARSHAL_OP_GL_GET_BUFFER_POINTER_OES",
}
_GL_LIFETIME_OPERATIONS = {
    "glBufferData": "SR_MARSHAL_OP_GL_BUFFER_DATA",
    "glDeleteBuffers": "SR_MARSHAL_OP_GL_DELETE_BUFFERS",
}
_GL_SHADOW_OPERATIONS = {
    "glBufferData": "SR_MARSHAL_OP_GL_BUFFER_DATA_TRACKED",
    "glBufferSubData": "SR_MARSHAL_OP_GL_BUFFER_SUB_DATA",
}
# Local ops own guest state or storage and do not fetch a caller GOT target.
_LOCAL_OPERATIONS = {
    **{symbol: value[0] for symbol, value in LEGACY_ATOMICS.items()},
    **{symbol: "SR_MARSHAL_OP_" + value[0] for symbol, value in CXX_ALLOCATIONS.items()},
}


@dataclass(frozen=True, slots=True)
class ImportContract:
    prototype: Prototype | None
    boundary_override: str | None
    errno: str
    marshal_operation: str | None
    hle_operation: int | None
    local_marshal_operation: str | None
    host_owned_result: tuple[str, tuple[str, ...]] | None
    returns_guest_argument: bool
    callback_kind: str | None
    released_handle: tuple[int, str, str] | None
    gl_owned_operation: str | None
    gl_lifetime_operation: str | None
    gl_shadow_operation: str | None


_MARSHALLED = GL_OWNED_POINTERS.keys() | LEGACY_ATOMICS.keys() | NATIVE_LIBC_CONTRACTS.keys() | CXX_ALLOCATIONS.keys()
_NATIVE = _HLE_OPERATIONS.keys()
_PROTOTYPES = _catalog()


def _row(symbol: str) -> ImportContract:
    prototype = _PROTOTYPES.get(symbol)
    boundary = (
        "HLE_MARSHAL" if symbol in _MARSHALLED else
        "INLINE" if symbol in _INLINE else
        "HLE_NATIVE" if symbol in _NATIVE or (prototype and prototype.variadic) else None
    )
    caller_operation = _MARSHAL_OPERATIONS.get(symbol)
    local_operation = _LOCAL_OPERATIONS.get(symbol)
    owned_result = None
    if symbol in _HOST_OWNED_RESULTS:
        operation, arguments = _HOST_OWNED_RESULTS[symbol]
        owned_result = (operation, tuple(arguments))
        if symbol in _LOCAL_HOST_RESULTS:
            local_operation = operation
        else:
            caller_operation = operation
    return ImportContract(
        prototype=prototype,
        boundary_override=boundary,
        errno="guest_errno" if symbol in _GUEST_ERRNO else "preserve",
        marshal_operation=caller_operation,
        hle_operation=_HLE_OPERATIONS.get(symbol),
        local_marshal_operation=local_operation,
        host_owned_result=owned_result,
        returns_guest_argument=symbol in _ARGUMENT_RESULTS,
        callback_kind=_CALLBACK_KIND.get(symbol),
        released_handle=_RELEASED_HANDLES.get(symbol),
        gl_owned_operation=_GL_OWNED_OPERATIONS.get(symbol),
        gl_lifetime_operation=_GL_LIFETIME_OPERATIONS.get(symbol),
        gl_shadow_operation=_GL_SHADOW_OPERATIONS.get(symbol),
    )


IMPORT_CONTRACTS: Final = MappingProxyType({
    symbol: _row(symbol)
    for symbol in sorted(_PROTOTYPES.keys() | _NATIVE | _INLINE | _GUEST_ERRNO
                         | _MARSHALLED | _MARSHAL_OPERATIONS.keys() | _LOCAL_OPERATIONS.keys()
                         | _HOST_OWNED_RESULTS.keys() | _ARGUMENT_RESULTS | _CALLBACK_KIND.keys()
                         | _RELEASED_HANDLES.keys() | _GL_OWNED_OPERATIONS.keys()
                         | _GL_LIFETIME_OPERATIONS.keys() | _GL_SHADOW_OPERATIONS.keys())
})
PROTOTYPES: Final = MappingProxyType({
    symbol: row.prototype for symbol, row in IMPORT_CONTRACTS.items() if row.prototype is not None
})
HLE_NATIVE_IDS: Final = MappingProxyType({
    symbol: row.hle_operation for symbol, row in IMPORT_CONTRACTS.items() if row.hle_operation is not None
})

def _by_field(field: str):
    return MappingProxyType({
        symbol: value
        for symbol, row in IMPORT_CONTRACTS.items()
        if (value := getattr(row, field)) is not None
    })


MARSHAL_OPERATIONS: Final = _by_field("marshal_operation")
LOCAL_MARSHAL_OPERATIONS: Final = _by_field("local_marshal_operation")
HOST_OWNED_RESULTS: Final = _by_field("host_owned_result")
ARGUMENT_RESULTS: Final = frozenset(
    symbol for symbol, row in IMPORT_CONTRACTS.items() if row.returns_guest_argument
)
CALLBACK_KINDS: Final = _by_field("callback_kind")
RELEASED_HANDLES: Final = _by_field("released_handle")
GL_OWNED_OPERATIONS: Final = _by_field("gl_owned_operation")
GL_LIFETIME_OPERATIONS: Final = _by_field("gl_lifetime_operation")
GL_SHADOW_OPERATIONS: Final = _by_field("gl_shadow_operation")
