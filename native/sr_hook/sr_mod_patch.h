#pragma once
/* Byte patches on the translated game. A mod's ARM32 replacement bytes are
   translated on the device into a native island following the SR register
   contract; the translated code of every patched guest instruction branches
   to it. Guest image bytes are edited too, so self-reads see the patch.
   Callouts (`add lr, pc, #4; ldr pc, [pc, #-4]; .word token`) call a typed
   native adapter registered with sr_mod_patch_callout. */
#include <stddef.h>
#include <stdint.h>
#include "sr_hook.h"
#include "modframework/mod_api.h"

namespace modframework { struct GamePatchPlan; }

/* Compact guest-instruction map of the bound product library ("SRCM" blob):
   runs of consecutive A32 instructions with contiguous host code. */
struct sr_mod_code_map_header {
    uint32_t magic, version, run_count, length_count, long_count, function_count;
};
struct sr_mod_code_run {
    uint32_t guest;        /* first guest PC (image address) */
    uint32_t count;        /* A32 instructions in the run */
    uint32_t host_offset;  /* host offset of the first instruction */
    uint32_t first_length; /* index of its host length in the length table */
    uint32_t function;     /* owning translated function, for branch targets */
};
struct sr_mod_code_long { uint32_t index, words; };

/* Bind after sr_mod_compat_bind. `map` is the embedded blob; returns false
   when it does not describe the bound product (checked against entries). */
bool sr_mod_patch_bind(const void* map, size_t map_bytes, uintptr_t host_base, uint32_t guest_base,
                       const uint32_t* entry_guests, const uintptr_t* entry_hosts, size_t entry_count);

/* Optional source facts stored after the map ("SRCF", sr_mod_code_map.py
   build_facts): live NZCV per instruction, registers and host state that
   later rewrites rely on, and image words folded into code. With them bound,
   a patch that would break such a rewrite is rejected instead of applied.
   SRCF v2 also carries qualified bounded-switch edges and frozen proof words.
   Those words are checked at bind time and protected against later writes;
   other indirect control flow retains conservative admission. */
bool sr_mod_patch_bind_facts(const void* facts, size_t bytes);

/* True when [guest, guest + size) holds an image word folded into translated
   code. Translated code no longer reads such a word, so it must never change:
   writable data views over it are refused like data patches. */
bool sr_mod_patch_folded(uint32_t guest, size_t size);

mf_result_v1 sr_mod_patch_resolve(const char* library, uint64_t offset, const void* expected,
                                  const void* replacement, size_t size,
                                  modframework::GamePatchPlan* plan);

extern "C" {
/* A 32-bit token standing for a native adapter in patch bytes (never a
   guest address); 0 when the table is full. */
uint32_t sr_mod_patch_callout(sr_hook_function adapter);
/* Guest return address (ARM32 lr) of the innermost hooked call or patch
   callout on this thread, 0 outside one. */
uint32_t sr_mod_hook_guest_return(void);
}
