/* Printing, scanning and log functions built on the ones Android already lends the game. */
#include "libc32.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int __android_log_write(int priority, const char *tag, const char *text);

int __android_log_vprint(int priority, const char *tag, const char *format, va_list arguments) {
    char text[1024];
    vsnprintf(text, sizeof(text), format, arguments);
    return __android_log_write(priority, tag, text);
}

int vasprintf(char **out, const char *format, va_list arguments) {
    va_list again;
    va_copy(again, arguments);
    int size = vsnprintf(NULL, 0, format, arguments);
    *out = size < 0 ? NULL : malloc((size_t)size + 1);
    if (*out != NULL) vsnprintf(*out, (size_t)size + 1, format, again);
    else size = -1;
    va_end(again);
    return size;
}

int asprintf(char **out, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    int size = vasprintf(out, format, arguments);
    va_end(arguments);
    return size;
}

int vprintf(const char *format, va_list arguments) { return vfprintf(stdout, format, arguments); }

int fscanf(FILE *file, const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    int count = vfscanf(file, format, arguments);
    va_end(arguments);
    return count;
}

void perror(const char *prefix) {
    const char *message = strerror(errno);
    if (prefix != NULL && *prefix != '\0') fprintf(stderr, "%s: %s\n", prefix, message);
    else fprintf(stderr, "%s\n", message);
}

/* A 32-bit fpos_t is the offset itself. */
int fgetpos(FILE *file, fpos_t *position) {
    long at = ftell(file);
    if (at < 0) return -1;
    memcpy(position, &at, sizeof(at));
    return 0;
}

int fsetpos(FILE *file, const fpos_t *position) {
    long at;
    memcpy(&at, position, sizeof(at));
    return fseek(file, at, SEEK_SET);
}
