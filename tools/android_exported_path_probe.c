/*
 * Bounded native test application for scalar exported-path sequences.
 * The host adapter owns JSON parsing; this process only loads one library and
 * invokes an explicit ABI signature so calls cannot silently use the wrong ABI.
 */

extern void *dlopen(const char *path, int flags);
extern void *dlsym(void *handle, const char *name);
extern int dlclose(void *handle);
extern long strtol(const char *text, char **end, int base);
extern int printf(const char *format, ...);

enum {
    RTLD_NOW = 2,
    EXIT_USAGE = 2,
    EXIT_LOAD_FAILED = 10,
    EXIT_SYMBOL_FAILED = 11,
    EXIT_SIGNATURE_FAILED = 12,
};

static int text_equal(const char *left, const char *right) {
    while (*left != 0 && *left == *right) {
        ++left;
        ++right;
    }
    return *left == *right;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        return EXIT_USAGE;
    }
    int steps = (int)strtol(argv[2], 0, 10);
    if (steps <= 0) {
        return EXIT_USAGE;
    }
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == 0) {
        return EXIT_LOAD_FAILED;
    }

    int cursor = 3;
    printf("{\"steps\":[");
    for (int index = 0; index < steps; ++index) {
        if (cursor + 2 >= argc) {
            return EXIT_USAGE;
        }
        const char *symbol = argv[cursor++];
        const char *signature = argv[cursor++];
        int argument_count = (int)strtol(argv[cursor++], 0, 10);
        if (argument_count < 0 || cursor + argument_count > argc) {
            return EXIT_USAGE;
        }
        void *address = dlsym(handle, symbol);
        if (address == 0) {
            return EXIT_SYMBOL_FAILED;
        }

        long result = 0;
        int has_result = 1;
        if (text_equal(signature, "i32_i32") && argument_count == 1) {
            int argument = (int)strtol(argv[cursor], 0, 0);
            result = ((int (*)(int))address)(argument);
        } else if (text_equal(signature, "i32_void") && argument_count == 0) {
            result = ((int (*)(void))address)();
        } else if (text_equal(signature, "void_i32") && argument_count == 1) {
            int argument = (int)strtol(argv[cursor], 0, 0);
            ((void (*)(int))address)(argument);
            has_result = 0;
        } else if (text_equal(signature, "void_void") && argument_count == 0) {
            ((void (*)(void))address)();
            has_result = 0;
        } else {
            return EXIT_SIGNATURE_FAILED;
        }
        cursor += argument_count;
        printf(
            "%s{\"entry_symbol\":\"%s\",\"return_value\":",
            index == 0 ? "" : ",",
            symbol
        );
        if (has_result) {
            printf("{\"type\":\"int32\",\"value\":%ld}", result);
        } else {
            printf("null");
        }
        printf("}");
    }
    printf("],\"buffers\":{},\"global_writes\":{},\"external_calls\":[]}\n");
    dlclose(handle);
    return 0;
}
