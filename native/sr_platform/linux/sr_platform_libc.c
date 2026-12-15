/* Bionic/liblog symbols the translated code and the runtime import that glibc
 * lacks. Linked into every product library with hidden visibility, so each
 * library binds its own copy and nothing interposes glibc process-wide. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HIDDEN __attribute__((visibility("hidden")))

/* android/log.h priorities: 2 VERBOSE .. 7 FATAL, 8 SILENT. */
static int log_threshold(void) {
    static int threshold;
    int value = __atomic_load_n(&threshold, __ATOMIC_RELAXED);
    if (value == 0) {
        const char *text = getenv("ARMPORT_LOG_PRIORITY");
        value = text ? atoi(text) : 3;  /* DEBUG and above */
        if (value < 2 || value > 8) value = 3;
        __atomic_store_n(&threshold, value, __ATOMIC_RELAXED);
    }
    return value;
}

/* Returns a positive count like liblog; filtered messages still succeed. */
HIDDEN int __android_log_write(int priority, const char *tag, const char *text) {
    static const char letters[] = "??VDIWEFS";
    if (priority < log_threshold()) return 1;
    int written = fprintf(stderr, "%c/%s: %s\n",
                          priority >= 0 && priority <= 8 ? letters[priority] : '?',
                          tag ? tag : "", text ? text : "(null)");
    return written > 0 ? written : 1;
}

/* Bionic's message format, then abort like assert(3). */
HIDDEN __attribute__((noreturn)) void __assert2(const char *file, int line,
                                                const char *function, const char *expression) {
    fprintf(stderr, "%s:%d: %s: assertion \"%s\" failed\n", file ? file : "?", line,
            function ? function : "?", expression ? expression : "?");
    abort();
}

/* BSD strlcat; glibc only gained it in 2.38, above the platform floor. */
HIDDEN size_t strlcat(char *destination, const char *source, size_t size) {
    size_t used = strnlen(destination, size);
    size_t length = strlen(source);
    if (used == size) return size + length;
    size_t copy = length < size - used - 1 ? length : size - used - 1;
    memcpy(destination + used, source, copy);
    destination[used + copy] = '\0';
    return used + length;
}
