    .arch armv8-a
    .text
    .p2align 2

    .global sr_f_d5_activity
    .hidden sr_f_d5_activity
    .type sr_f_d5_activity, %function
sr_f_d5_activity:
    cmp x0, #0
    cset w0, ne
    ret
    .size sr_f_d5_activity, .-sr_f_d5_activity

    .global sr_f_d5_info
    .hidden sr_f_d5_info
    .type sr_f_d5_info, %function
sr_f_d5_info:
    add w0, w0, #100
    ret
    .size sr_f_d5_info, .-sr_f_d5_info

    .global sr_f_d5_process
    .hidden sr_f_d5_process
    .type sr_f_d5_process, %function
sr_f_d5_process:
    ldrb w1, [x0]
    mov w2, #0x5a
    eor w1, w1, w2
    strb w1, [x0]
    mov w0, #202
    ret
    .size sr_f_d5_process, .-sr_f_d5_process

    .section .note.GNU-stack,"",%progbits
