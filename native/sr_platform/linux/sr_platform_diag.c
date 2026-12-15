/* Fail-closed reporting shared by the platform backend. Misses are lookups the
 * game made that the platform does not provide; the boot gate requires 0. */
#include "sr_platform.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MISS_RECORDS 64

static pthread_mutex_t miss_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned miss_total, miss_records;
static struct { char kind[16], name[112]; unsigned count; } misses[MISS_RECORDS];

void sr_platform_miss(const char *kind, const char *name) {
    pthread_mutex_lock(&miss_lock);
    ++miss_total;
    unsigned index = 0;
    while (index < miss_records && (strcmp(misses[index].kind, kind) != 0 ||
                                    strcmp(misses[index].name, name) != 0)) ++index;
    if (index == miss_records && miss_records < MISS_RECORDS) {
        snprintf(misses[index].kind, sizeof(misses[index].kind), "%s", kind);
        snprintf(misses[index].name, sizeof(misses[index].name), "%s", name);
        ++miss_records;
    }
    if (index < MISS_RECORDS) ++misses[index].count;
    pthread_mutex_unlock(&miss_lock);
    fprintf(stderr, "armport-platform: miss %s %s\n", kind, name);
}

unsigned sr_platform_miss_count(void) {
    pthread_mutex_lock(&miss_lock);
    unsigned total = miss_total;
    pthread_mutex_unlock(&miss_lock);
    return total;
}

static void print_misses(void) {
    pthread_mutex_lock(&miss_lock);
    fprintf(stderr, "armport-platform: misses=%u distinct=%u\n", miss_total, miss_records);
    for (unsigned i = 0; i < miss_records; ++i)
        fprintf(stderr, "armport-platform:   %s %s x%u\n", misses[i].kind, misses[i].name,
                misses[i].count);
    pthread_mutex_unlock(&miss_lock);
}

void sr_platform_fail(const char *reason, const char *name) {
    fprintf(stderr, "armport-platform: FAIL reason=%s name=%s\n", reason, name ? name : "?");
    print_misses();
    abort();
}
