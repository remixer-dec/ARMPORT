/* Executes the generated D4 boundary DATA entry against a modelled window:
 * the boundary image is mapped but the table backing granule is not. */
#include "sr_runtime.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define WINDOW_SIZE 0x1000000U
static uint8_t *window;
static int committed, commits, prebinds;

void *sr_rt_window_base(void) { return window; }
int sr_rt_window_writable(uint32_t address, uint32_t size) {
    uint64_t end = (uint64_t)address + size;
    if (address == 0 || end > WINDOW_SIZE) return 0;
    if (end > BACKING_LOW && address < BACKING_HIGH)
        return committed && address >= BACKING_LOW && end <= BACKING_HIGH;
    return 1;
}
int sr_rt_window_commit(uint32_t low, uint32_t high, int protection) {
    assert(low == BACKING_LOW && high == BACKING_HIGH && protection == SR_PROT_READ_WRITE);
    ++commits; committed = 1; return 0;
}
int sr_rt_marshal_file_prebind(unsigned char *base, unsigned int sf) {
    assert(base == window && sf == SF_OBJECT);
    ++prebinds; return 0;
}
/* Reverse-entry bridge dependencies of the shared helper; not exercised. */
int sr_rt_enter(const struct sr_runtime_tables *tables) { (void)tables; return EINVAL; }
int sr_rt_call_guest(struct sr_guest_call *call) { (void)call; return SR_CALL_NO_CONTEXT; }

extern int sr_boundary_data_initialize(uint8_t *window);
extern const uint8_t sr_device_ctype[1536], sr_device_tolower[1536];

static uint32_t word(uint32_t at) { uint32_t value; memcpy(&value, window + at, 4); return value; }

int main(void) {
    window = mmap(NULL, WINDOW_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(window != MAP_FAILED);
    assert(sr_boundary_data_initialize(window) == 0);
    assert(commits == 1 && prebinds == 1);
    assert(word(CTYPE_OBJECT) == CTYPE_BACKING && word(TOLOWER_OBJECT) == TOLOWER_BACKING);
    assert(memcmp(window + CTYPE_BACKING, sr_device_ctype, 1536) == 0);
    assert(memcmp(window + TOLOWER_BACKING, sr_device_tolower, 1536) == 0);
    /* Bionic's tolower table is indexed by c + 1 and maps 'A' to 'a'. */
    uint16_t lowered; memcpy(&lowered, window + TOLOWER_BACKING + 2 * ('A' + 1), 2);
    assert(lowered == 'a');
    assert(word(GUARD_OBJECT) != 0);
    /* The boundary owner's constructor and the Linux M0 loader may both call
     * it; the second call must not re-randomize or re-bind anything. */
    uint32_t guard = word(GUARD_OBJECT);
    assert(sr_boundary_data_initialize(window) == 0);
    assert(commits == 1 && prebinds == 1 && word(GUARD_OBJECT) == guard);
    puts("BOUNDARY_DATA_INIT decision=PASS commit=backing_granule once=PASS tolower=bionic");
    return 0;
}
