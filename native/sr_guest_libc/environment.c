/* One environment for all 32-bit libraries. Code that reads `environ` directly
 * needs 32-bit pointers, so every environment function works on this copy. */
#include "libc32.h"
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char *nothing[1];
char **environ = nothing;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static bool loaded;
static size_t capacity;

static size_t entries(void) {
    size_t count = 0;
    while (environ != NULL && environ[count] != NULL) ++count;
    return count;
}

static bool append(char *entry) {
    size_t count = entries();
    if (environ == NULL || environ == nothing || count + 2 > capacity) {
        size_t grown = count + 32;
        char **table = malloc(grown * sizeof(*table));
        if (table == NULL) return false;
        if (count != 0) memcpy(table, environ, count * sizeof(*table));
        environ = table; /* The old table may still be in use by a reader. */
        capacity = grown;
    }
    environ[count + 1] = NULL;
    environ[count] = entry;
    return true;
}

static void load(void) {
    if (loaded) return;
    loaded = true;
    int saved = errno, file = open("/proc/self/environ", O_RDONLY);
    char *text = NULL;
    size_t size = 0, room = 0;
    while (file >= 0) {
        if (room - size < 2) {
            room += 4096;
            char *larger = realloc(text, room);
            if (larger == NULL) break;
            text = larger;
        }
        ssize_t count = read(file, text + size, room - size - 1);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        size += (size_t)count;
    }
    if (file >= 0) close(file);
    if (text != NULL) {
        text[size] = '\0';
        for (size_t at = 0; at < size; at += strlen(text + at) + 1)
            if (strchr(text + at, '=') != NULL && !append(text + at)) break;
    }
    errno = saved;
}

static char **find(const char *name, size_t size) {
    for (char **entry = environ; entry != NULL && *entry != NULL; ++entry)
        if (strncmp(*entry, name, size) == 0 && (*entry)[size] == '=') return entry;
    return NULL;
}

char *getenv(const char *name) {
    size_t size = strlen(name);
    pthread_mutex_lock(&lock);
    load();
    char **entry = find(name, size);
    char *value = entry != NULL ? *entry + size + 1 : NULL;
    pthread_mutex_unlock(&lock);
    return value;
}

int setenv(const char *name, const char *value, int overwrite) {
    if (*name == '\0' || strchr(name, '=') != NULL) return refuse(EINVAL);
    size_t size = strlen(name), length = strlen(value);
    int result = 0;
    pthread_mutex_lock(&lock);
    load();
    char **entry = find(name, size);
    if (entry == NULL || overwrite) {
        /* A caller may still hold the old value, so it is never freed. */
        char *text = malloc(size + length + 2);
        if (text != NULL) {
            memcpy(text, name, size);
            text[size] = '=';
            memcpy(text + size + 1, value, length + 1);
            if (entry != NULL) *entry = text;
            else if (!append(text)) { free(text); text = NULL; }
        }
        if (text == NULL) result = refuse(ENOMEM);
    }
    pthread_mutex_unlock(&lock);
    return result;
}

int unsetenv(const char *name) {
    if (*name == '\0' || strchr(name, '=') != NULL) return refuse(EINVAL);
    size_t size = strlen(name);
    pthread_mutex_lock(&lock);
    load();
    for (char **entry; (entry = find(name, size)) != NULL;)
        for (; *entry != NULL; ++entry) entry[0] = entry[1];
    pthread_mutex_unlock(&lock);
    return 0;
}

int clearenv(void) {
    pthread_mutex_lock(&lock);
    loaded = true;
    environ = nothing;
    pthread_mutex_unlock(&lock);
    return 0;
}
