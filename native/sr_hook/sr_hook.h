#ifndef ARMPORT_SR_HOOK_H
#define ARMPORT_SR_HOOK_H

/*
 * SR-M1 reference hook trampoline for recompiled functions (FASTPATH §14).
 *
 * A hook replaces a recompiled entry (an sr_f_* function or alternate entry)
 * by rewriting the entry patch site, the reserved `nop` at its first
 * instruction, into a branch.  Hooks use the ARM32 calling convention of the
 * original, independent of its prototype:
 *
 *   - arguments: r0-r3 as the four uint32_t parameters; further arguments on
 *     the ARM32 stack, read with sr_hook_stack_argument();
 *   - 64-bit values as register pairs, floats as their bit patterns (softfp);
 *   - pointers as 32-bit game addresses: sr_hook_pointer() turns one into a
 *     host pointer inside the 4 GiB window;
 *   - the result is returned as (r1 << 32) | r0.
 *
 * `original` calls the next older hook, or the recompiled original after its
 * patch site.  Called by the hook's replacement during its own call (that
 * call is the innermost activation on the thread), it runs on the ARM32
 * stack unchanged.  Called anywhere else -- from another hook's body (a
 * deferred replay), while this hook's own original is still running guest
 * code, or from a thread with no hooked call -- it runs in a fresh ARM32
 * frame below everything live, so it never builds over a suspended guest
 * frame.  Stack arguments travel with sr_hook_call_original; a plain
 * four-word call there sees the words last written into the innermost
 * hooked call (sr_hook_stack_write*), else zeros.  The trampoline preserves the
 * per-thread context (x15), all 128 bits of V4-V7 (ARM32 d8-d15), and FPCR
 * across the hook; x19-x28 are preserved by the AArch64 ABI.  An exception
 * or longjmp that would unwind out of the original into the hook traps
 * SR_EH_ACROSS_HOST: the hook is host code.
 *
 * Nothing is generated per prototype.  Each installed hook owns two fixed
 * 32-byte stubs on a page dedicated to this install, loading its hook record
 * and branching to shared trampoline code. The direct branch backend needs
 * a nearby page; an external backend owns its own branch-range handling.
 */

#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef uint64_t (*sr_hook_function)(uint32_t r0, uint32_t r1, uint32_t r2, uint32_t r3);

struct sr_hook;

/* Install `replacement` at the recompiled entry for guest address `guest`
   (interworking: bit 0 = Thumb).  A guest address is hookable exactly when
   the runtime's dispatch table lists it as a function or alternate entry.
   On success *original receives the callable that continues the chain. */
int sr_hook_install_guest(uint32_t guest, sr_hook_function replacement,
                          sr_hook_function *original, struct sr_hook **handle);

/* The same, for a known recompiled entry address (an sr_f_* symbol).  The
   address must start with the SR entry frame: patch site, stp, mov, str. */
int sr_hook_install(void *entry, sr_hook_function replacement,
                    sr_hook_function *original, struct sr_hook **handle);

/* Adapt an external inline-hook backend (e.g. ShadowHook UNIQUE) to the
   same ARM32 contract. Backend installation must occur while this target
   is quiescent; it returns a relocated guest-convention original, never
   a C-callable original. The bridge supplies the C-callable `original`.
   Backend code/stubs must remain valid for any already executing calls. */
typedef void *(*sr_hook_backend_install)(void *entry, void *bridge, void **original);
typedef int (*sr_hook_backend_uninstall)(void *backend_handle);
int sr_hook_install_backend(void *entry, sr_hook_function replacement,
                            sr_hook_function *original, struct sr_hook **handle,
                            sr_hook_backend_install install,
                            sr_hook_backend_uninstall uninstall);

/* Install a direct hook: native code that itself follows the recompiled
   calling contract. The patch site branches through a nearby FP observation
   adapter; there is no prototype conversion or shadow record. Pending guest
   FPSR is materialized before native execution and after a tail to original;
   native-only FPSR changes are isolated from the guest. `target` is entered as the
   recompiled function would be (w0-w3 arguments, w27 ARM32 sp, x28 window,
   x15 context, w10 ARM32 lr, x30 host return).  It preserves x10, x15,
   V4-V7, FPCR and the AArch64 callee-saved registers, calls nothing, and
   either returns its result in w0 or continues the game with a tail branch
   to *original (an environment-restoring tail to the recompiled original) holding the
   registers it was entered with.  Whoever admits `target` proves that
   contract (the launcher's build audits it); this layer cannot.  Only an
   unhooked entry accepts a direct hook; ordinary hooks may chain above it. */
int sr_hook_install_direct(void *entry, void *target, void **original,
                           struct sr_hook **handle);

/* Install a leaf hook: an ordinary AAPCS64 `kernel` that never calls game
   code, entered from the recompiled entry through a per-hook stub that keeps
   x15 and V4-V7 (sr_hook_trampoline.S). The kernel is called as
   (w0, w1, w2, w3, ARM32 sp, window) and returns the result in w0/w1. There
   is no original to continue: nothing chains onto a leaf, and the same
   entry rules as sr_hook_install_direct apply. */
int sr_hook_install_leaf(void *entry, void *kernel, struct sr_hook **handle);

/* Remove one hook from its chain.  Its stubs stay mapped, because another
   thread may still be executing them; they then continue to `original`. */
int sr_hook_uninstall(struct sr_hook *handle);

/* ARM32 stack argument `index` (0 = the fifth argument) of the current call:
   the words of a call made through sr_hook_call_original while no shadow
   record was pushed since (a framework chain link called as the previous
   link's original), else those of the innermost hooked call on this thread;
   0 when there is neither. */
uint32_t sr_hook_stack_argument(uint32_t index);
/* Checked access for typed adapters. Original-call adapters restore all words
   they temporarily write. Both require an active hook record. */
int sr_hook_stack_read(uint32_t index, uint32_t *value);
int sr_hook_stack_write(uint32_t index, uint32_t value);
/* One checked span per operation for bounded typed adapters (at most 60 stack
   words). Exchange reads the original span before changing any byte. These
   operations retain no context or permission facts across native calls.
   Native buffers must be valid for count words. Exchange requires values,
   saved and the guest span to be disjoint. Range rejection changes neither
   the guest span nor saved; this is not synchronization against concurrent
   remapping or writes by another thread. */
int sr_hook_stack_read_words(uint32_t index, uint32_t *values, uint32_t count);
int sr_hook_stack_write_words(uint32_t index, const uint32_t *values, uint32_t count);
int sr_hook_stack_exchange_words(uint32_t index, const uint32_t *values,
                                uint32_t *saved, uint32_t count);
/* The span sr_hook_stack_read_words would copy (same checks), read-only, or
   NULL. For a typed adapter's immediate copy into its own words: no native
   buffer address leaves the adapter, so its SafeStack frame needs no
   unsafe-stack lookup. Valid until the next native call or shadow record. */
const uint32_t *sr_hook_stack_view(uint32_t index, uint32_t count);

/* Call `original` with `count` ARM32 argument words: words[0..3] in r0-r3,
   the rest (at most 60) as its stack arguments.  `original` is one from an
   install above or any four-word function that reads its stack arguments
   with sr_hook_stack_* (a framework chain link).  Reaching the trampoline,
   in the hook's own innermost call the words replace the caller's argument
   words for the call and are restored after it; anywhere else they fill the
   fresh frame.  Returns (r1 << 32) | r0.  Aborts on a count out of range or
   an ARM32 stack that cannot hold or restore the words. */
uint64_t sr_hook_call_original(sr_hook_function original, const uint32_t *words, uint32_t count);

/* By-value forms for typed adapters without stack words, identical to
   sr_hook_call_original(original, {r0..r3}, 4) and sr_rt_call_guest of a call
   with no stack arguments (status: an SR_CALL_* code). Arguments and result
   stay in registers, so the caller's SafeStack frame keeps no unsafe object. */
uint64_t sr_hook_call_original4(sr_hook_function original, uint32_t r0, uint32_t r1,
                                uint32_t r2, uint32_t r3);
struct sr_hook_guest_result {
    uint64_t result;             /* (r1 << 32) | r0 */
    int64_t status;
};
struct sr_hook_guest_result sr_hook_call_guest4(uint32_t target, uint32_t r0, uint32_t r1,
                                                uint32_t r2, uint32_t r3);

/* Host address of a 32-bit game address (NULL for 0). */
void *sr_hook_pointer(uint32_t guest);

#if defined(__cplusplus)
}
#endif

#endif
