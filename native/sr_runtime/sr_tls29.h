#ifndef ARMPORT_SR_TLS29_H
#define ARMPORT_SR_TLS29_H

/* Contract between the runtime and libthreadbooster.so, the native ELF TLS helper.
 *
 * NDK r23 emulates every thread-local at API 24: each access calls
 * __emutls_get_address, which calls pthread_getspecific. Native ELF TLS needs
 * Android 10 (API 29), so the helper is built separately for API 29 and is
 * never a DT_NEEDED of the launcher; the runtime dlopens it on Android 10+
 * and keeps it loaded for the process.
 *
 * The helper gives each thread SR_TLS29_SLOTS pointer slots. They start null
 * and live as long as the thread; the helper never reads or frees them. A
 * thread exit cleanup still needs a pthread key destructor. Raise the ABI
 * when the slot count or a function changes. */
#define SR_TLS29_LIBRARY "libthreadbooster.so"
#define SR_TLS29_ABI 1U
#define SR_TLS29_SLOTS 16U

/* Slot owners. */
#define SR_TLS29_SLOT_THREAD_CONTEXT 0U
#define SR_TLS29_SLOT_MOD_THREAD_STATE 1U
/* Slots 2..5 are raw object-representation storage for the HLE import scope.
 * Access with memcpy, never by evaluating these four slots as pointers. */
#define SR_TLS29_SLOT_HLE_IMPORT_SCOPE 2U
#define SR_TLS29_HLE_IMPORT_SCOPE_SLOTS 4U
#define SR_TLS29_SLOT_HLE_IMPORT_READY 6U

/* unsigned sr_tls29_abi(void);  returns SR_TLS29_ABI
 * void **sr_tls29_slots(void);  this thread's slots */
#define SR_TLS29_ABI_SYMBOL "sr_tls29_abi"
#define SR_TLS29_SLOTS_SYMBOL "sr_tls29_slots"

#endif
