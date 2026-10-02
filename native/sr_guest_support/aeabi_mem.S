/*
 * SR-C1 RTABI memory helpers (ARM RTABI 4.3.4).
 *
 * The instruction sequences are those of compiler-rt's aeabi_memcpy.S,
 * aeabi_memmove.S, and aeabi_memset.S in the NDK r23 builtins archive.  The
 * archive defines them with hidden visibility, so they cannot be exported;
 * these default-visibility copies are exported instead.  The tail branches
 * resolve through this image's PLT to the memcpy/memmove/memset imports,
 * which SR binds to boundary thunks.
 *
 * __aeabi_memset takes (dest, n, c): note the swapped operand order relative
 * to memset(dest, c, n).
 */
    .syntax unified
    .arch armv7-a
    .arm
    .text

    .p2align 2
    .globl __aeabi_memcpy
    .type __aeabi_memcpy, %function
__aeabi_memcpy:
    b memcpy
    .size __aeabi_memcpy, . - __aeabi_memcpy

    .p2align 2
    .globl __aeabi_memmove
    .type __aeabi_memmove, %function
__aeabi_memmove:
    b memmove
    .size __aeabi_memmove, . - __aeabi_memmove

    .p2align 2
    .globl __aeabi_memset
    .type __aeabi_memset, %function
__aeabi_memset:
    mov r3, r1
    mov r1, r2
    mov r2, r3
    b memset
    .size __aeabi_memset, . - __aeabi_memset

    .section .note.GNU-stack, "", %progbits
