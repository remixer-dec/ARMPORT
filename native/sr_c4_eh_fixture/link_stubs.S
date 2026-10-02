/*
 * Unversioned link-only libc provider for the SR-C4 fixture (see
 * native/sr_guest_support/link_stubs.S for why the NDK stubs' GNU symbol
 * versions are avoided).  Nothing here enters the fixture image.
 */

    .syntax unified
    .arm
    .text

    .macro SR_LINK_STUB name
    .global \name
    .type \name, %function
\name:
    bx lr
    .size \name, .-\name
    .endm

    SR_LINK_STUB abort
    SR_LINK_STUB free
    SR_LINK_STUB malloc
    SR_LINK_STUB memcpy
    SR_LINK_STUB memset
    SR_LINK_STUB pthread_getspecific
    SR_LINK_STUB pthread_key_create
    SR_LINK_STUB pthread_mutex_lock
    SR_LINK_STUB pthread_mutex_unlock
    SR_LINK_STUB pthread_once
    SR_LINK_STUB pthread_setspecific
    SR_LINK_STUB realloc
    SR_LINK_STUB siglongjmp
    SR_LINK_STUB sigsetjmp
    SR_LINK_STUB strcmp
    SR_LINK_STUB write

    .section .note.GNU-stack,"",%progbits
