/* Benchmark input, compiled twice by the existing NDK Clang for Linux:
 * -femulated-tls and -fno-emulated-tls. No Android or host headers required. */
struct probe_value {
    unsigned long initial;
    void *pointer;
} __attribute__((aligned(64)));

#define VALUE(n) static _Thread_local struct probe_value value##n = {0x2468ace0UL, 0}
VALUE(0); VALUE(1); VALUE(2); VALUE(3);
VALUE(4); VALUE(5); VALUE(6); VALUE(7);

static struct probe_value *address(unsigned index) {
    switch (index) {
#define CASE(n) case n: return &value##n
        CASE(0); CASE(1); CASE(2); CASE(3);
        CASE(4); CASE(5); CASE(6); CASE(7);
        default: __builtin_trap();
    }
}

__attribute__((visibility("default"))) void *probe_address(unsigned index) {
    return address(index);
}

__attribute__((visibility("default"), noinline)) void *probe_read(unsigned index) {
    return address(index)->pointer;
}
