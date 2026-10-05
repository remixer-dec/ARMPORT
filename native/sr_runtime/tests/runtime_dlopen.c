#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc != 3) return 64;
    if (dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL) == NULL) {
        fprintf(stderr, "first dlopen failed: %s\n", dlerror());
        return 1;
    }
    if (dlopen(argv[2], RTLD_NOW | RTLD_GLOBAL) == NULL) {
        fprintf(stderr, "second dlopen failed: %s\n", dlerror());
        return 2;
    }
    return 3;
}
