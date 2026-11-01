/* Independent compiler va_arg control. Run the ARMv7 object under Unicorn;
 * do not reproduce its alignment or cursor rules in the fixture generator. */
#include <stdarg.h>
#include <stdint.h>

_Static_assert(sizeof(va_list) == 4, "ARM32 va_list pointer transport");
_Static_assert(sizeof(long double) == 8, "Android ARM binary64 long double");
_Static_assert(sizeof(long) == 4 && sizeof(void *) == 4, "ARM ILP32");

void sr_test_arm_va_capture(uint64_t *output, uint32_t start,
                             const unsigned *types, unsigned count) {
    va_list arguments;
    __builtin_memcpy(&arguments, &start, sizeof(arguments));
    for (unsigned i = 0; i < count; ++i) {
        /* These numbers describe test input types; the implementation enum is
         * checked against this independently compiled sequence by the caller. */
        switch (types[i]) {
        case 0: output[i] = (uint32_t)va_arg(arguments, int); break;
        case 1: output[i] = va_arg(arguments, unsigned); break;
        case 2: output[i] = va_arg(arguments, long long); break;
        case 3: output[i] = va_arg(arguments, unsigned long long); break;
        case 4: {
            union { double real; uint64_t bits; } value;
            value.real = va_arg(arguments, double);
            output[i] = value.bits;
            break;
        }
        case 5: {
            union { long double real; uint64_t bits; } value;
            value.real = va_arg(arguments, long double);
            output[i] = value.bits;
            break;
        }
        case 6: output[i] = (uintptr_t)va_arg(arguments, void *); break;
        default: output[i] = UINT64_MAX;
        }
    }
    va_end(arguments);
}

/* Include the compiler's actual register-save/stack va_start construction,
 * rather than testing only lists whose initial address the harness supplied. */
void sr_test_arm_va_start(uint64_t *output, uint32_t *start_output, ...) {
    static const unsigned types[] = {0, 1, 2, 4, 6, 5, 3, 0, 4};
    va_list arguments;
    va_start(arguments, start_output);
    uint32_t start;
    __builtin_memcpy(&start, &arguments, sizeof(start));
    *start_output = start;
    sr_test_arm_va_capture(output, start, types, sizeof(types)/sizeof(types[0]));
    va_end(arguments);
}
