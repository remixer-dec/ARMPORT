/*
 * Minimal Bionic process used by the host adapter to prove dlopen/dlsym.
 * Prototypes are local so the exit gate does not need an extracted NDK SDK.
 */

extern void *dlopen(const char *path, int flags);
extern void *dlsym(void *handle, const char *name);

enum {
    RTLD_NOW = 2,
    EXIT_USAGE = 2,
    EXIT_LOAD_FAILED = 10,
    EXIT_SYMBOL_FAILED = 11,
};

int main(int argc, char **argv) {
    if (argc < 2) {
        return EXIT_USAGE;
    }
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == 0) {
        return EXIT_LOAD_FAILED;
    }
    for (int index = 2; index < argc; ++index) {
        if (dlsym(handle, argv[index]) == 0) {
            return EXIT_SYMBOL_FAILED;
        }
    }
    return 0;
}
