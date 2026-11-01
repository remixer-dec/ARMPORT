#include "sr_runtime.h"
    .arch armv8-a
    .text
    .p2align 2
    .global cxx_guest_begin,cxx_guest_end,cxx_guest_main,cxx_guest_oom
    .hidden cxx_guest_begin,cxx_guest_end,cxx_guest_main,cxx_guest_oom
cxx_guest_begin:
cxx_guest_main:
    stp x29,x30,[sp,#-48]!
    stp x15,x10,[sp,#16]
    str w27,[x15,#SR_CTX_GUEST_SP]
    mov w0,#80
    bl sr_thunk__Znaj
    str w0,[sp,#32]
    bl cxx_guest_check
    ldr x15,[sp,#16]
    ldr w0,[sp,#32]
    bl sr_thunk__ZdaPv
    mov w0,#123
    ldp x15,x10,[sp,#16]
    ldp x29,x30,[sp],#48
    ret
cxx_guest_oom:
    stp x29,x30,[sp,#-32]!
    stp x15,x10,[sp,#16]
    str w27,[x15,#SR_CTX_GUEST_SP]
    mov w0,#-1
    bl sr_thunk__Znwj
    bl cxx_oom_returned
    brk #0
cxx_guest_end:
    .section .note.GNU-stack,"",%progbits
