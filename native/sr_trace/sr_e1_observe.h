#ifndef ARMPORT_SR_E1_OBSERVE_H
#define ARMPORT_SR_E1_OBSERVE_H
#include <stdbool.h>
#include <stdint.h>

/* Observe this process only. Unreadable storage, including unmap/protection
   races, fails without signal handlers or direct untrusted-pointer reads.
   Copies are not atomic snapshots of concurrently modified guest memory.
   Failed copies can contain a prefix in the LOCAL destination; discard it.
   Both operations preserve errno and never modify source memory. */
bool sr_e1_observe_copy(void *destination, const void *source, uint32_t length);
bool sr_e1_observe_string(const void *source, uint8_t unit, uint32_t limit,
                          bool require_terminator, uint32_t *length);
/* i32 key/value pairs ending with a key sentinel. Includes that sentinel;
   a sentinel used as a VALUE is ordinary data. NULL denotes an empty list. */
bool sr_e1_observe_i32_pairs(const void *source, uint32_t sentinel,
                            uint32_t limit, uint32_t *length);
#endif
