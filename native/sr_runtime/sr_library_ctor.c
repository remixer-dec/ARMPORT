/* Linked once into each product library beside its generated table object. */

#include "sr_runtime.h"

#include <stdlib.h>
#include <stdio.h>

extern const struct sr_runtime_tables sr_library_tables
    __attribute__((visibility("hidden")));

__attribute__((constructor)) static void sr_library_constructor(void) {
    int status = sr_rt_register(&sr_library_tables);
    if (status != 0) {
        fprintf(stderr, "%s runtime registration failed: %d\n", sr_library_tables.library_name, status);
        abort();
    }
}
