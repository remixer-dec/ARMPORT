#include "armport_fixture.h"

#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the v1 fixture must be built for little-endian 32-bit ARM"
#endif

extern const unsigned char armport_fixture_source_v1[];
extern const unsigned char armport_fixture_return_sentinel_v1[];

typedef struct ArmportFixtureLaunchV1 {
    uint32_t registers[13];
    uint32_t stack_pointer;
    uint32_t return_address;
    uint32_t source_address;
    uint32_t nzcv;
} ArmportFixtureLaunchV1;

extern void armport_fixture_run_v1(const ArmportFixtureLaunchV1* launch);

typedef struct ArmportCaptureV1 {
    sigjmp_buf jump;
    volatile sig_atomic_t armed;
    volatile sig_atomic_t captured;
    uint32_t return_address;
    uint32_t registers[13];
    uint32_t stack_pointer;
    uint32_t cpsr;
    uint32_t program_counter;
} ArmportCaptureV1;

static ArmportCaptureV1* volatile active_capture;

static volatile uint32_t fixture_constructor_count;
static uint32_t fixture_global_state = ARMPORT_ISOLATION_GLOBAL_INITIAL;
static __thread uint32_t fixture_tls_state = ARMPORT_ISOLATION_TLS_INITIAL;
static uint32_t fixture_memory_state[4] = {
    ARMPORT_ISOLATION_MEMORY_0,
    ARMPORT_ISOLATION_MEMORY_1,
    ARMPORT_ISOLATION_MEMORY_2,
    ARMPORT_ISOLATION_MEMORY_3,
};

__attribute__((constructor))
static void fixture_constructor(void) {
    ++fixture_constructor_count;
}

static int fixture_isolation_state_is_initial(void) {
    static const uint32_t expected_memory[4] = {
        ARMPORT_ISOLATION_MEMORY_0,
        ARMPORT_ISOLATION_MEMORY_1,
        ARMPORT_ISOLATION_MEMORY_2,
        ARMPORT_ISOLATION_MEMORY_3,
    };
    return fixture_constructor_count == 1U &&
        fixture_global_state == ARMPORT_ISOLATION_GLOBAL_INITIAL &&
        fixture_tls_state == ARMPORT_ISOLATION_TLS_INITIAL &&
        memcmp(fixture_memory_state, expected_memory, sizeof(expected_memory)) == 0;
}

static void contaminate_fixture_isolation_state(void) {
    fixture_global_state = UINT32_C(0xfedcba98);
    fixture_tls_state = UINT32_C(0x89abcdef);
    for (size_t index = 0; index < 4U; ++index) {
        fixture_memory_state[index] ^= UINT32_C(0xffffffff);
    }
}

static void capture_signal(int signal_number, siginfo_t* info, void* raw_context) {
    (void)info;
    ArmportCaptureV1* capture = active_capture;
    ucontext_t* context = (ucontext_t*)raw_context;
    if (signal_number != SIGILL || capture == 0 || !capture->armed || context == 0 ||
        ((uint32_t)context->uc_mcontext.arm_pc & ~1U) != capture->return_address) {
        _exit(126);
    }
    capture->registers[0] = (uint32_t)context->uc_mcontext.arm_r0;
    capture->registers[1] = (uint32_t)context->uc_mcontext.arm_r1;
    capture->registers[2] = (uint32_t)context->uc_mcontext.arm_r2;
    capture->registers[3] = (uint32_t)context->uc_mcontext.arm_r3;
    capture->registers[4] = (uint32_t)context->uc_mcontext.arm_r4;
    capture->registers[5] = (uint32_t)context->uc_mcontext.arm_r5;
    capture->registers[6] = (uint32_t)context->uc_mcontext.arm_r6;
    capture->registers[7] = (uint32_t)context->uc_mcontext.arm_r7;
    capture->registers[8] = (uint32_t)context->uc_mcontext.arm_r8;
    capture->registers[9] = (uint32_t)context->uc_mcontext.arm_r9;
    capture->registers[10] = (uint32_t)context->uc_mcontext.arm_r10;
    capture->registers[11] = (uint32_t)context->uc_mcontext.arm_fp;
    capture->registers[12] = (uint32_t)context->uc_mcontext.arm_ip;
    capture->stack_pointer = (uint32_t)context->uc_mcontext.arm_sp;
    capture->cpsr = (uint32_t)context->uc_mcontext.arm_cpsr;
    capture->program_counter = (uint32_t)context->uc_mcontext.arm_pc & ~1U;
    capture->captured = 1;
    capture->armed = 0;
    siglongjmp(capture->jump, 1);
}

static int checked_page_size(size_t* result) {
    const long value = sysconf(_SC_PAGESIZE);
    if (value <= 0 || ((unsigned long)value & ((unsigned long)value - 1UL)) != 0UL ||
        (unsigned long)value > 1024UL * 1024UL) return 0;
    *result = (size_t)value;
    return 1;
}

static void set_failure(ArmportFixtureOutputV1* output, int32_t status, uint32_t detail) {
    memset(output, 0, sizeof(*output));
    output->magic = ARMPORT_FIXTURE_OUTPUT_MAGIC;
    output->abi_version = ARMPORT_FIXTURE_ABI_VERSION;
    output->struct_size = (uint32_t)sizeof(*output);
    output->status = status;
    output->failure_detail = detail;
}

__attribute__((visibility("default")))
int armport_fixture_entry_v1(const ArmportFixtureInputV1* input,
                             ArmportFixtureOutputV1* output) {
    if (output == 0) return ARMPORT_FIXTURE_INPUT_INVALID;
    set_failure(output, ARMPORT_FIXTURE_INPUT_INVALID, 1U);
    if (input == 0 || input->magic != ARMPORT_FIXTURE_INPUT_MAGIC ||
        input->abi_version != ARMPORT_FIXTURE_ABI_VERSION ||
        input->struct_size != sizeof(*input) || input->nzcv > 15U ||
        input->stack_size != ARMPORT_FIXTURE_MAX_STACK_BYTES ||
        input->logical_stack_pointer < input->stack_size ||
        (input->logical_stack_pointer & 0xfffU) != 0U ||
        input->instruction_limit < 2U) return output->status;

    const uint32_t source_address = (uint32_t)(uintptr_t)armport_fixture_source_v1;
    const uint32_t return_address = (uint32_t)(uintptr_t)armport_fixture_return_sentinel_v1;
    static const uint8_t expected_source[8] = {0x01, 0x00, 0x80, 0xe2, 0x1e, 0xff, 0x2f, 0xe1};
    if (input->native_source_address != source_address ||
        input->native_return_address != return_address ||
        memcmp((const void*)(uintptr_t)source_address, expected_source, sizeof(expected_source)) != 0) {
        set_failure(output, ARMPORT_FIXTURE_BINDING_INVALID, 2U);
        return output->status;
    }
    if (!fixture_isolation_state_is_initial()) {
        set_failure(output, ARMPORT_FIXTURE_CAPTURE_FAILED, 8U);
        return output->status;
    }
    // Deliberately dirty fixture-owned mutable state. A second invocation in
    // the same process would fail above; the worker's one-exec-child-per-job
    // boundary must give every later job a constructor-clean image.
    contaminate_fixture_isolation_state();

    size_t page_size = 0;
    if (!checked_page_size(&page_size) || page_size < input->stack_size || page_size > SIZE_MAX / 3U) {
        set_failure(output, ARMPORT_FIXTURE_MAPPING_FAILED, 3U);
        return output->status;
    }
    const size_t stack_mapping_size = page_size * 3U;
    uint8_t* stack_mapping = mmap(0, stack_mapping_size, PROT_NONE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack_mapping == MAP_FAILED ||
        mprotect(stack_mapping + page_size, page_size, PROT_READ | PROT_WRITE) != 0) {
        if (stack_mapping != MAP_FAILED) munmap(stack_mapping, stack_mapping_size);
        set_failure(output, ARMPORT_FIXTURE_MAPPING_FAILED, 4U);
        return output->status;
    }
    uint8_t* native_stack_top = stack_mapping + page_size * 2U;
    uint8_t* native_stack_bytes = native_stack_top - input->stack_size;
    memcpy(native_stack_bytes, input->stack_bytes, input->stack_size);

    const size_t signal_stack_size = page_size < 16384U ? 16384U : page_size;
    void* signal_mapping = mmap(0, signal_stack_size, PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (signal_mapping == MAP_FAILED) {
        munmap(stack_mapping, stack_mapping_size);
        set_failure(output, ARMPORT_FIXTURE_MAPPING_FAILED, 5U);
        return output->status;
    }

    stack_t old_stack;
    stack_t signal_stack;
    memset(&signal_stack, 0, sizeof(signal_stack));
    signal_stack.ss_sp = signal_mapping;
    signal_stack.ss_size = signal_stack_size;
    struct sigaction old_action;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_sigaction = capture_signal;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    if (sigaltstack(&signal_stack, &old_stack) != 0) {
        munmap(signal_mapping, signal_stack_size);
        munmap(stack_mapping, stack_mapping_size);
        set_failure(output, ARMPORT_FIXTURE_SIGNAL_FAILED, 6U);
        return output->status;
    }
    if (sigaction(SIGILL, &action, &old_action) != 0) {
        sigaltstack(&old_stack, 0);
        munmap(signal_mapping, signal_stack_size);
        munmap(stack_mapping, stack_mapping_size);
        set_failure(output, ARMPORT_FIXTURE_SIGNAL_FAILED, 6U);
        return output->status;
    }

    ArmportCaptureV1 capture;
    memset(&capture, 0, sizeof(capture));
    capture.return_address = return_address;
    active_capture = &capture;
    ArmportFixtureLaunchV1 launch;
    memcpy(launch.registers, input->registers, sizeof(launch.registers));
    launch.stack_pointer = (uint32_t)(uintptr_t)native_stack_top;
    launch.return_address = return_address;
    launch.source_address = source_address;
    launch.nzcv = input->nzcv;

    if (sigsetjmp(capture.jump, 1) == 0) {
        capture.armed = 1;
        armport_fixture_run_v1(&launch);
        capture.armed = 0;
    }
    active_capture = 0;

    int status = ARMPORT_FIXTURE_OK;
    if (!capture.captured || capture.program_counter != return_address ||
        capture.stack_pointer != (uint32_t)(uintptr_t)native_stack_top) {
        status = ARMPORT_FIXTURE_CAPTURE_FAILED;
        set_failure(output, status, 7U);
    } else {
        memset(output, 0, sizeof(*output));
        output->magic = ARMPORT_FIXTURE_OUTPUT_MAGIC;
        output->abi_version = ARMPORT_FIXTURE_ABI_VERSION;
        output->struct_size = (uint32_t)sizeof(*output);
        output->status = ARMPORT_FIXTURE_OK;
        memcpy(output->registers, capture.registers, sizeof(output->registers));
        output->nzcv = (capture.cpsr >> 28U) & 15U;
        output->native_stack_pointer = capture.stack_pointer;
        output->stack_size = input->stack_size;
        output->native_entry_address = source_address;
        output->native_exit_address = capture.program_counter;
        output->instruction_count = 2U;
        output->memory_region_count = 0U;
        output->completed_effect_count = 0U;
        memcpy(output->stack_bytes, native_stack_bytes, input->stack_size);
    }

    sigaction(SIGILL, &old_action, 0);
    sigaltstack(&old_stack, 0);
    munmap(signal_mapping, signal_stack_size);
    munmap(stack_mapping, stack_mapping_size);
    return status;
}
