/*
 * Hidden __aeabi_memclr{,4,8} for the SR-C4 fixture.
 *
 * NDK r23's libc++abi.a calls them, but the product boundary ledger has no
 * entry for them (MBExp and fmodex use memset). Forwarding to memset keeps
 * the fixture's import set inside that ledger without changing semantics:
 * __aeabi_memclr(dest, n) == memset(dest, 0, n).
 */

    .syntax unified
    .arm
    .text

    .macro SR_MEMCLR name
    .global \name
    .hidden \name
    .type \name, %function
    .p2align 2
\name:
    .fnstart
    mov r2, r1
    mov r1, #0
    b memset
    .cantunwind
    .fnend
    .size \name, .-\name
    .endm

    SR_MEMCLR __aeabi_memclr
    SR_MEMCLR __aeabi_memclr4
    SR_MEMCLR __aeabi_memclr8

    .section .note.GNU-stack,"",%progbits
