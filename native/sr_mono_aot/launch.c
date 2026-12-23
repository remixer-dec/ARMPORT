/* launch LIBMONO ASSEMBLY_DIR MONO_ARGUMENTS...
   Runs the compiler that is built into a game's own 32-bit Mono library. */
#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 4) return 64;
    void *mono = dlopen(argv[1], RTLD_NOW | RTLD_GLOBAL);
    if (mono == NULL) {
        fprintf(stderr, "launch: %s\n", dlerror());
        return 90;
    }
    int (*run)(int, char **) = (int (*)(int, char **))dlsym(mono, "mono_main");
    void (*directories)(const char *, const char *) =
        (void (*)(const char *, const char *))dlsym(mono, "mono_set_dirs");
    if (run == NULL || directories == NULL) {
        fprintf(stderr, "launch: %s\n", dlerror());
        return 91;
    }
    directories(argv[2], argv[2]);
    setvbuf(stdout, NULL, _IONBF, 0);
    return run(argc - 2, argv + 2);
}
