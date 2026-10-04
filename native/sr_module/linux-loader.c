#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int (*run_fn)(void);
typedef uint32_t (*count_fn)(void);
typedef uint32_t (*hit_fn)(uint32_t);
typedef const char *(*name_fn)(uint32_t);

static int run_initializers(void *handle, const char *owner,
                            const char *tag,
                            uint32_t *used) {
    char run_symbol[256], count_symbol[256], hit_symbol[256], name_symbol[256];
    if (snprintf(run_symbol, sizeof(run_symbol), "sr_c5_m0_run_%s", tag) >= (int)sizeof(run_symbol) ||
        snprintf(count_symbol, sizeof(count_symbol), "sr_c5_m0_stub_count_%s", tag) >= (int)sizeof(count_symbol) ||
        snprintf(hit_symbol, sizeof(hit_symbol), "sr_c5_m0_stub_hit_%s", tag) >= (int)sizeof(hit_symbol) ||
        snprintf(name_symbol, sizeof(name_symbol), "sr_c5_m0_stub_name_%s", tag) >= (int)sizeof(name_symbol)) return 65;
    run_fn run = (run_fn)dlsym(handle, run_symbol);
    count_fn count = (count_fn)dlsym(handle, count_symbol);
    hit_fn hit = (hit_fn)dlsym(handle, hit_symbol);
    name_fn name = (name_fn)dlsym(handle, name_symbol);
    if (run == NULL || count == NULL || hit == NULL || name == NULL) {
        fprintf(stderr, "%s M0 controls missing: %s\n", owner, dlerror());
        return 4;
    }
    int status = run();
    if (status != 0) {
        fprintf(stderr, "%s initializers returned %d\n", owner, status);
        return 5;
    }
    for (uint32_t index = 0; index < count(); ++index) {
        if (hit(index)) {
            const char *value = name(index);
            if (value == NULL) return 6;
            printf("STUB\t%s\t%s\n", owner, value);
            ++*used;
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    /* Directory followed by (owner, filename, control tag) triples in the
     * dependency order supplied by the validated product profile. */
    if (argc < 5 || (argc - 2) % 3 != 0) return 64;
    for (int index = 2; index < argc; index += 3) {
        char path[4096];
        if (snprintf(path, sizeof(path), "%s/%s", argv[1], argv[index + 1]) >= (int)sizeof(path)) return 65;
        if (dlopen(path, RTLD_NOW | RTLD_GLOBAL) == NULL) {
            fprintf(stderr, "%s load failed: %s\n", argv[index], dlerror());
            return 2;
        }
    }
    uint32_t used = 0;
    for (int index = 2; index < argc; index += 3) {
        char path[4096];
        if (snprintf(path, sizeof(path), "%s/%s", argv[1], argv[index + 1]) >= (int)sizeof(path)) return 65;
        void *handle = dlopen(path, RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
        if (handle == NULL) return 3;
        int status = run_initializers(handle, argv[index], argv[index + 2], &used);
        if (status != 0) return status;
    }
    printf("SR-C5 Linux load PASS initializers=all stubs=%u\n", used);
    return 0;
}
