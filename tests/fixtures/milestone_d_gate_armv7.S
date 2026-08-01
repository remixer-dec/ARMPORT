.syntax unified
.arm

.text
.p2align 2
.global add_one
.type add_one, %function
add_one:
    add r0, r0, #1
    bx lr
.size add_one, .-add_one

.p2align 2
.global armport_gate_init
.hidden armport_gate_init
.type armport_gate_init, %function
armport_gate_init:
    bx lr
.size armport_gate_init, .-armport_gate_init

.section .init_array,"aw",%init_array
.p2align 2
.word armport_gate_init

.section .note.GNU-stack,"",%progbits
