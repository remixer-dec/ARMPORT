#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int (*early_entry_fn)(void);
typedef void (*activity_entry_fn)(void *, void *, uint64_t);
typedef int (*result_fn)(void);

static void *open_library(const char *directory, const char *name, int flags) {
    char path[4096];
    const int count = snprintf(path, sizeof(path), "%s/%s", directory, name);
    if (count < 0 || (size_t)count >= sizeof(path)) return NULL;
    return dlopen(path, flags);
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "success") != 0 &&
                      strcmp(argv[1], "mismatch") != 0)) return 64;
    void *mb = open_library(argv[2], "libMBExpMobile.so", RTLD_NOW | RTLD_GLOBAL);
    if (mb == NULL) {
        fprintf(stderr, "MBExp load failed: %s\n", dlerror());
        return 1;
    }
    void *fmod = open_library(argv[2], "libfmodex.so",
                              RTLD_NOW | RTLD_GLOBAL | RTLD_NOLOAD);
    if (fmod == NULL) {
        fprintf(stderr, "fmod dependency missing: %s\n", dlerror());
        return 2;
    }
    early_entry_fn early = (early_entry_fn)dlsym(
        fmod, "Java_org_fmod_FMODAudioDevice_fmodGetInfo");
    activity_entry_fn activity = (activity_entry_fn)dlsym(mb, "ANativeActivity_onCreate");
    result_fn result = (result_fn)dlsym(mb, "sr_c5r_activity_result");
    if (early == NULL || activity == NULL || result == NULL) return 3;
    const int early_result = early();
    if (early_result != 0) return early_result;
    activity(NULL, NULL, 0);
    const int activity_result = result();
    if (activity_result != 0) return activity_result;
    if (strcmp(argv[1], "mismatch") == 0) {
        (void)open_library(argv[2], "libsr-c5r-duplicate.so", RTLD_NOW | RTLD_GLOBAL);
        return 4;
    }
    printf("early-jni=PASS initializer-order=1,2 direct-cross=PASS indirect-cross=2/2\n");
    return 0;
}
