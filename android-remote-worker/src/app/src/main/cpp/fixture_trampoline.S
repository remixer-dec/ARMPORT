    .syntax unified
    .arm
    .text
    .align 2

    .hidden armport_fixture_run_v1
    .global armport_fixture_run_v1
    .type armport_fixture_run_v1, %function
armport_fixture_run_v1:
    ldr r1, [r0, #64]
    mrs r2, cpsr
    bic r2, r2, #0xf0000000
    orr r2, r2, r1, lsl #28
    msr cpsr_f, r2
    ldmia r0, {r0-r12, sp, lr, pc}
    .size armport_fixture_run_v1, .-armport_fixture_run_v1

    .section .text.armport_fixture_source,"ax",%progbits
    .align 2
    .hidden armport_fixture_source_v1
    .global armport_fixture_source_v1
    .type armport_fixture_source_v1, %function
armport_fixture_source_v1:
    .inst 0xe2800001
    .inst 0xe12fff1e
    .size armport_fixture_source_v1, .-armport_fixture_source_v1

    .align 2
    .hidden armport_fixture_return_sentinel_v1
    .global armport_fixture_return_sentinel_v1
    .type armport_fixture_return_sentinel_v1, %function
armport_fixture_return_sentinel_v1:
    .inst 0xe7f000f0
    .size armport_fixture_return_sentinel_v1, .-armport_fixture_return_sentinel_v1

    .section .note.GNU-stack,"",%progbits
