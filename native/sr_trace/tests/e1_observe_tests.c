#define _GNU_SOURCE 1
#include "sr_e1_observe.h"
#include "sr_e1_extent.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "observe-check line=%d\n", __LINE__); return 1; } } while (0)
int main(void) {
    long page = sysconf(_SC_PAGESIZE);
    CHECK(page > 512);
    unsigned char *storage = mmap(NULL, (size_t)page * 2, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(storage != MAP_FAILED);
    CHECK(!mprotect(storage + page, (size_t)page, PROT_NONE));
    unsigned char out[16] = {0};
    uint32_t length = 123;
    errno = 37;
    CHECK(sr_e1_observe_copy(NULL, NULL, 0));
    CHECK(!sr_e1_observe_copy(out, NULL, 1) && errno == 37);
    CHECK(!sr_e1_observe_copy(out, (void *)UINTPTR_MAX, 2) && errno == 37);
    CHECK(!sr_e1_observe_copy(out, (void *)1, 4) && errno == 37);
    CHECK(!sr_e1_observe_copy(out, storage + page - 1, 2) && errno == 37);
    CHECK(sr_e1_observe_string(NULL, 1, 1024, true, &length) && !length);
    CHECK(sr_e1_observe_string((void *)1, 1, 0, false, &length) && !length);
    CHECK(!sr_e1_observe_string((void *)1, 1, 1024, true, &length) && errno == 37);
    memcpy(storage + page - 4, "abc", 4);
    CHECK(sr_e1_observe_string(storage + page - 4, 1, 1024, true, &length) && length == 3);
    memcpy(storage + page - 2, "us", 2); /* non-terminated configuration output */
    CHECK(sr_e1_observe_copy(out, storage + page - 2, 2) && !memcmp(out, "us", 2));
    CHECK(!sr_e1_observe_string(storage + page - 2, 1, 1024, true, &length));
    CHECK(sr_e1_observe_string(storage + page - 2, 1, 2, false, &length) && length == 2);
    memset(storage + page - 8, 0, 8); storage[page - 8] = 'x';
    CHECK(sr_e1_observe_string(storage + page - 8, 4, 1024, true, &length) && length == 4);
    CHECK(!sr_e1_observe_string(storage + page - 8, 4, 3, true, &length));
    CHECK(!sr_e1_observe_string(storage, 2, 16, true, &length));
    memset(storage, 'x', 512);
    CHECK(!sr_e1_observe_string(storage, 1, 512, true, &length));
    CHECK(sr_e1_observe_string(storage, 1, 512, false, &length) && length == 512);
    memset(out, 'y', sizeof(out));
    char *(*volatile copy_string)(char *, const char *, size_t) = strncpy;
    copy_string((char *)out, "abcdef", 3);
    CHECK(!memcmp(out, "abc", 3) && out[3] == 'y'); /* independent libc behavior */
    memset(out, 'y', sizeof(out));
    copy_string((char *)out, "a", 4);
    CHECK(out[0] == 'a' && !out[1] && !out[2] && !out[3] && out[4] == 'y');
    uint32_t pairs[] = {1, 0x3038, 2, 9, 0x3038}; /* sentinel is valid as a value */
    CHECK(sr_e1_observe_i32_pairs(pairs, 0x3038, sizeof(pairs), &length) && length == sizeof(pairs));
    CHECK(sr_e1_observe_i32_pairs(NULL, 0x3038, 0, &length) && !length);
    CHECK(sr_e1_observe_i32_pairs(pairs + 4, 0x3038, 4, &length) && length == 4);
    CHECK(!sr_e1_observe_i32_pairs(pairs, 0x3038, sizeof(pairs) - 1, &length));
    CHECK(!sr_e1_observe_i32_pairs(pairs, 0x3038, 4, &length));
    CHECK(!sr_e1_observe_i32_pairs((void *)1, 0x3038, 16, &length));
    CHECK(!sr_e1_observe_i32_pairs((void *)UINTPTR_MAX, 0x3038, 16, &length));
    memcpy(storage + page - 4, pairs + 4, 4);
    CHECK(sr_e1_observe_i32_pairs(storage + page - 4, 0x3038, 16, &length) && length == 4);
    memcpy(storage + page - 4, pairs, 4);
    CHECK(!sr_e1_observe_i32_pairs(storage + page - 4, 0x3038, 16, &length));
    CHECK(!sr_e1_observe_i32_pairs(storage + page - 2, 0x3038, 16, &length));
    const unsigned capacities[] = {0, 1, 4, 8};
    for (unsigned i = 0; i < sizeof(capacities) / sizeof(capacities[0]); ++i) {
        char formatted[16]; memset(formatted, '?', sizeof(formatted));
        int returned = snprintf(formatted, capacities[i], "%s%d", "abcd", 5);
        CHECK(returned == 5);
        CHECK(sr_e1_numeric_extent(SR_E1_LEN_RESULT_NUL_MIN_ARG, capacities[i], 0, 1,
            (uint32_t)returned, 1, SR_E1_RESULT_SIGNED, &length));
        CHECK(length == (capacities[i] < 6 ? capacities[i] : 6));
        CHECK(!length || formatted[length - 1] == 0);
        CHECK(formatted[length] == '?');
    }
    CHECK(errno == 37);
    CHECK(!munmap(storage, (size_t)page * 2));
    puts("native-observation=PASS invalid protected partial bounded narrow wide truncation padding errno");
    return 0;
}
