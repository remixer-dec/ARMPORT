/* Independent host-GLES startup timing; never game acceptance evidence.
 * Reads the existing stock shader tree, changes no game data or settings. */
#define _POSIX_C_SOURCE 200809L
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <dirent.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define EGL_FUNCTIONS(X) X(eglGetDisplay) X(eglInitialize) X(eglBindAPI) X(eglChooseConfig) \
    X(eglCreateContext) X(eglCreatePbufferSurface) X(eglMakeCurrent) X(eglDestroySurface) \
    X(eglDestroyContext) X(eglTerminate)
#define GL_FUNCTIONS(X) X(glCreateShader) X(glShaderSource) X(glCompileShader) \
    X(glGetShaderiv) X(glGetShaderInfoLog) X(glGetString) X(glGetIntegerv) X(glCreateProgram) \
    X(glAttachShader) X(glLinkProgram) X(glGetProgramiv) X(glDeleteProgram) X(glDeleteShader)
#define DECLARE(name) static __typeof__(&name) p_##name = &name;
EGL_FUNCTIONS(DECLARE)
GL_FUNCTIONS(DECLARE)
#undef DECLARE
static int load_driver(const char *directory) {
    char path[1024];
    if (snprintf(path, sizeof(path), "%s/libGLESv2_angle.so", directory) >= (int)sizeof(path)) return 0;
    void *gl = dlopen(path, RTLD_NOW | RTLD_GLOBAL);
    if (!gl) { fprintf(stderr, "driver_load=%s\n", dlerror()); return 0; }
    if (snprintf(path, sizeof(path), "%s/libEGL_angle.so", directory) >= (int)sizeof(path)) return 0;
    void *egl = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!egl) { fprintf(stderr, "driver_load=%s\n", dlerror()); return 0; }
#define LOAD_EGL(name) p_##name = (__typeof__(p_##name))dlsym(egl, #name); if (!p_##name) return 0;
#define LOAD_GL(name) p_##name = (__typeof__(p_##name))dlsym(gl, #name); if (!p_##name) return 0;
    EGL_FUNCTIONS(LOAD_EGL)
    GL_FUNCTIONS(LOAD_GL)
#undef LOAD_EGL
#undef LOAD_GL
    return 1;
}
#define eglGetDisplay p_eglGetDisplay
#define eglInitialize p_eglInitialize
#define eglBindAPI p_eglBindAPI
#define eglChooseConfig p_eglChooseConfig
#define eglCreateContext p_eglCreateContext
#define eglCreatePbufferSurface p_eglCreatePbufferSurface
#define eglMakeCurrent p_eglMakeCurrent
#define eglDestroySurface p_eglDestroySurface
#define eglDestroyContext p_eglDestroyContext
#define eglTerminate p_eglTerminate
#define glCreateShader p_glCreateShader
#define glShaderSource p_glShaderSource
#define glCompileShader p_glCompileShader
#define glGetShaderiv p_glGetShaderiv
#define glGetShaderInfoLog p_glGetShaderInfoLog
#define glGetString p_glGetString
#define glGetIntegerv p_glGetIntegerv
#define glCreateProgram p_glCreateProgram
#define glAttachShader p_glAttachShader
#define glLinkProgram p_glLinkProgram
#define glGetProgramiv p_glGetProgramiv
#define glDeleteProgram p_glDeleteProgram
#define glDeleteShader p_glDeleteShader

static double now(void) {
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static GLuint shader(const char *path, GLenum type, unsigned *failures) {
    FILE *f = fopen(path, "rb"); if (!f) return 0;
    if (fseek(f, 0, SEEK_END)) { fclose(f); return 0; }
    long n = ftell(f);
    if (n <= 0 || n > (1 << 20) || fseek(f, 0, SEEK_SET)) { fclose(f); return 0; }
    char *text = malloc(n + 1);
    if (!text || fread(text, 1, n, f) != (size_t)n) { free(text); fclose(f); return 0; }
    fclose(f); text[n] = 0;
    GLuint s = glCreateShader(type);
    const GLchar *p = text; GLint length = (GLint)n, ok = 0;
    glShaderSource(s, 1, &p, &length); glCompileShader(s);
    glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
    if (!ok) {
        char log[256]; glGetShaderInfoLog(s, sizeof(log), NULL, log);
        printf("compile_failure=%s detail=%.200s\n", path, log); ++*failures;
    }
    free(text); return s;
}
static int sort_names(const struct dirent **a, const struct dirent **b) {
    return strcmp((*a)->d_name, (*b)->d_name);
}
static int vertex(const struct dirent *d) {
    size_t n = strlen(d->d_name);
    return n > 8 && !strncmp(d->d_name, "vs_", 3) && !strcmp(d->d_name + n - 5, ".glsl");
}
int main(int argc, char **argv) {
    if (argc < 2 || argc > 3) { fprintf(stderr, "usage: shader-probe STOCK_SHADER_DIR [ANGLE_DIR]\n"); return 2; }
    if (argc == 3 && !load_driver(argv[2])) return 2;
    EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    EGLint major, minor, count;
    if (!eglInitialize(display, &major, &minor) || !eglBindAPI(EGL_OPENGL_ES_API)) return 2;
    EGLint attrs[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE,
                      EGL_OPENGL_ES2_BIT, EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8,
                      EGL_BLUE_SIZE, 8, EGL_NONE};
    EGLConfig config;
    if (!eglChooseConfig(display, attrs, &config, 1, &count) || !count) return 2;
    EGLint context_attrs[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLint surface_attrs[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
    EGLContext context = eglCreateContext(display, config, EGL_NO_CONTEXT, context_attrs);
    EGLSurface surface = eglCreatePbufferSurface(display, config, surface_attrs);
    if (!eglMakeCurrent(display, surface, surface, context)) return 2;
    printf("game_compatibility=HOST_DIAGNOSTIC renderer=%s version=%s\n",
           glGetString(GL_RENDERER), glGetString(GL_VERSION)); fflush(stdout);
    const char *extensions = (const char *)glGetString(GL_EXTENSIONS);
    GLint formats = 0;
    if (extensions && strstr(extensions, "GL_OES_get_program_binary"))
        glGetIntegerv(0x87fe, &formats); /* GL_NUM_PROGRAM_BINARY_FORMATS_OES */
    printf("program_binary_extension=%s formats=%d\n",
           extensions && strstr(extensions, "GL_OES_get_program_binary") ? "YES" : "NO", formats);
    struct dirent **names;
    int size = scandir(argv[1], &names, vertex, sort_names);
    if (size < 0) return 2;
    unsigned failures = 0, programs = 0; double start = now(), worst = 0;
    for (int i = 0; i < size; ++i) {
        char vpath[1024], fpath[1024];
        if (snprintf(vpath, sizeof(vpath), "%s/%s", argv[1], names[i]->d_name) >= (int)sizeof(vpath) ||
            snprintf(fpath, sizeof(fpath), "%s/fs_%s", argv[1], names[i]->d_name + 3) >= (int)sizeof(fpath)) return 2;
        double before = now();
        GLuint v = shader(vpath, GL_VERTEX_SHADER, &failures);
        GLuint f = shader(fpath, GL_FRAGMENT_SHADER, &failures);
        if (!v || !f) { printf("pair_read_failure=%s\n", names[i]->d_name); ++failures; }
        else {
            GLuint program = glCreateProgram(); GLint ok = 0;
            glAttachShader(program, v); glAttachShader(program, f);
            glLinkProgram(program); glGetProgramiv(program, GL_LINK_STATUS, &ok);
            if (!ok) { printf("link_failure=%s\n", names[i]->d_name); ++failures; }
            glDeleteProgram(program); ++programs;
        }
        if (v) glDeleteShader(v); if (f) glDeleteShader(f);
        double elapsed = now() - before; if (elapsed > worst) worst = elapsed;
        if (i == 0 || (i + 1) % 65 == 0)
            printf("programs=%u elapsed_ms=%.1f worst_pair_ms=%.1f\n", programs, (now() - start)*1000, worst*1000);
        fflush(stdout); free(names[i]);
    }
    free(names);
    printf("host_shader_startup programs=%u failures=%u total_ms=%.1f worst_pair_ms=%.1f\n",
           programs, failures, (now() - start)*1000, worst*1000);
    eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    eglDestroySurface(display, surface); eglDestroyContext(display, context); eglTerminate(display);
    return failures ? 1 : 0;
}
