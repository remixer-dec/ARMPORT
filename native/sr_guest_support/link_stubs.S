/*
 * Unversioned link-only providers for the SR-C1 guest support image.
 *
 * The final image must retain ordinary undefined imports and DT_NEEDED entries
 * for Android's libc.so and liblog.so, but it does not need the NDK stub
 * libraries' GNU symbol-version metadata. build.sh links temporary shared
 * providers made from this file. None of these bodies is copied into the
 * support image or shipped as a product artifact.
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

#if defined(SR_SUPPORT_STUB_LIBC)
    SR_LINK_STUB abort
    SR_LINK_STUB free
    SR_LINK_STUB malloc
    SR_LINK_STUB memcpy
    SR_LINK_STUB memmove
    SR_LINK_STUB memset
    SR_LINK_STUB pthread_mutex_lock
    SR_LINK_STUB pthread_mutex_unlock
#elif defined(SR_SUPPORT_STUB_LIBLOG)
    SR_LINK_STUB __android_log_write
#else
#error "select one SR support link-stub provider"
#endif

    .section .note.GNU-stack,"",%progbits
