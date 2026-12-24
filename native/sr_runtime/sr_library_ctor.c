/* Linked once into each product library beside its generated table object. */

#include "sr_runtime.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

extern const struct sr_runtime_tables sr_library_tables
    __attribute__((visibility("hidden")));

__attribute__((constructor)) static void sr_library_constructor(void) {
    int status = sr_rt_register(&sr_library_tables);
    if (status != 0) {
        fprintf(stderr, "%s runtime registration failed: %d\n", sr_library_tables.library_name, status);
        abort();
    }
#ifdef SR_START_TEXT_ADDRESS
    /* "start_screen" in the product profile: the text its options chose. */
    status = sr_rt_start_text(&sr_library_tables, getenv("ARMPORT_START_TEXT"),
                              SR_START_TEXT_ADDRESS, SR_START_TEXT_SIZE, SR_START_TEXT_CHAR);
    if (status != 0) {
        fprintf(stderr, "%s start text failed: %d\n", sr_library_tables.library_name, status);
        abort();
    }
#endif
#ifdef SR_FRAME_LIMIT_SLOT
    /* "refresh_rate" in the product profile: a chosen rate replaces the game's limit. */
    const char *limit = getenv("ARMPORT_FRAME_LIMIT");
    status = limit == NULL || strcmp(limit, "off") != 0 ? 0 :
        /* With the getter there, the game's request does nothing. */
        sr_rt_replace_engine_function(&sr_library_tables, SR_FRAME_LIMIT_SLOT, SR_FRAME_LIMIT_SETTER, SR_FRAME_LIMIT_GETTER);
    if (status != 0)
        fprintf(stderr, "%s frame limit stays: %d\n", sr_library_tables.library_name, status);
#endif
#ifdef SR_TOUCH_DRAG
    /* "unity_touch_drag" in the product profile. */
    extern int sr_rt_hle_touch_drag(const struct sr_runtime_tables *tables);
    status = sr_rt_hle_touch_drag(&sr_library_tables);
    if (status != 0)
        fprintf(stderr, "%s touch movement stays: %d\n", sr_library_tables.library_name, status);
#endif
#ifdef SR_GAME_TEXT
    /* "game_text" in the product profile: the language chosen at the start. */
    extern int sr_rt_hle_game_text(const struct sr_runtime_tables *tables);
    status = sr_rt_hle_game_text(&sr_library_tables);
    if (status != 0)
        fprintf(stderr, "%s texts stay: %d\n", sr_library_tables.library_name, status);
#endif
}
