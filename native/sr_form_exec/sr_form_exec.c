#define _GNU_SOURCE
#include "sr_exec_abi.h"
#include "../sr_runtime/sr_fp_status.h"

#include <asm/sigcontext.h>
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

_Static_assert(sizeof(struct sr_exec_state_v1) == 384, "state ABI size");
_Static_assert(sizeof(struct sr_exec_observation_v1) == 376, "observation ABI size");
_Static_assert(offsetof(struct sr_exec_state_v1, vectors) == 80, "state vector offset");
_Static_assert(offsetof(struct sr_exec_observation_v1, vectors) == 80, "observation vector offset");
_Static_assert(offsetof(struct sr_exec_observation_v1, outcome) == 336, "outcome offset");

static __thread sigjmp_buf g_recovery;
static __thread struct sr_exec_observation_v1* g_observation;
static __thread struct sr_exec_context_v1* g_context;
static __thread uintptr_t g_window;
static __thread uintptr_t g_code_start;
static __thread uintptr_t g_code_end;
static __thread uint32_t g_guest_pc;

static const struct fpsimd_context* find_fpsimd(const ucontext_t* context) {
    const uint8_t* cursor = context->uc_mcontext.__reserved;
    const uint8_t* end = cursor + sizeof(context->uc_mcontext.__reserved);
    while (cursor + sizeof(struct _aarch64_ctx) <= end) {
        const struct _aarch64_ctx* header = (const struct _aarch64_ctx*)cursor;
        if (header->magic == 0U && header->size == 0U) return NULL;
        if (header->size < sizeof(*header) || cursor + header->size > end) return NULL;
        if (header->magic == FPSIMD_MAGIC && header->size >= sizeof(struct fpsimd_context)) {
            return (const struct fpsimd_context*)cursor;
        }
        cursor += header->size;
    }
    return NULL;
}

static void capture_signal_state(int signal_number, siginfo_t* info, void* raw_context) {
    ucontext_t* context = (ucontext_t*)raw_context;
    struct sr_exec_observation_v1* output = g_observation;
    const unsigned long long* registers = context->uc_mcontext.regs;
    output->core[0] = (uint32_t)registers[0];
    output->core[1] = (uint32_t)registers[1];
    output->core[2] = (uint32_t)registers[2];
    output->core[3] = (uint32_t)registers[3];
    for (size_t index = 0; index < 8U; ++index) output->core[4U + index] = (uint32_t)registers[19U + index];
    output->core[12] = (uint32_t)registers[9];
    output->core[13] = (uint32_t)registers[27];
    output->core[14] = (uint32_t)registers[10];
    output->core[15] = g_guest_pc;
    output->nzcv = (uint32_t)((context->uc_mcontext.pstate >> 28U) & UINT64_C(0xf));
    output->fpscr = g_context->fpscr_image;
    output->q_flag = g_context->q_flag;
    output->ge_bits = g_context->ge_bits;
    const struct fpsimd_context* fpsimd = find_fpsimd(context);
    if (fpsimd == NULL && g_context->reserved != 0U) abort();
    if (fpsimd != NULL) {
        memcpy(output->vectors, fpsimd->vregs, sizeof(output->vectors));
        output->fpscr = sr_fp_status_materialized(output->fpscr, fpsimd->fpsr, g_context->reserved);
        if (!sr_fp_lanes_materialized(output->vectors, fpsimd->vregs,
                registers[14], registers[17], g_context->reserved)) abort();
    }
    output->signal_number = (uint32_t)signal_number;
    output->guest_pc = g_guest_pc;
    output->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    if (info != NULL) {
        const uintptr_t fault = (uintptr_t)info->si_addr;
        if (fault >= g_window && fault - g_window <= UINT32_MAX) {
            output->fault_guest_address = (uint32_t)(fault - g_window);
        }
    }
    const uintptr_t host_pc = (uintptr_t)context->uc_mcontext.pc;
    output->outcome = SR_EXEC_OUTCOME_SIGNAL;
    if (signal_number == SIGTRAP && host_pc >= g_code_start && host_pc + 8U <= g_code_end) {
        uint32_t instruction = 0U;
        memcpy(&instruction, (const void*)host_pc, sizeof(instruction));
        if ((instruction & UINT32_C(0xffe0001f)) == UINT32_C(0xd4200000)) {
            const uint32_t immediate = (instruction >> 5U) & UINT32_C(0xffff);
            uint32_t data_word = 0U;
            memcpy(&data_word, (const void*)(host_pc + 4U), sizeof(data_word));
            const bool static_landing =
                immediate >= SR_EXEC_LANDING_BRK_BASE + SR_EXEC_OUTCOME_BRANCH &&
                immediate <= SR_EXEC_LANDING_BRK_BASE + SR_EXEC_OUTCOME_DISPATCH;
            const bool dynamic_landing =
                immediate >= SR_EXEC_DYNAMIC_LANDING_BRK_BASE + SR_EXEC_OUTCOME_BRANCH &&
                immediate <= SR_EXEC_DYNAMIC_LANDING_BRK_BASE + SR_EXEC_OUTCOME_DISPATCH;
            if (immediate == SR_EXEC_ALIGNMENT_BRK &&
                registers[12] >= g_window && registers[12] - g_window <= UINT32_MAX) {
                output->outcome = SR_EXEC_OUTCOME_SIGNAL;
                output->signal_number = SIGBUS;
                output->fault_guest_address = (uint32_t)(registers[12] - g_window);
                output->guest_pc = data_word;
                output->core[15] = data_word;
            } else if (immediate == SR_EXEC_UNDEFINED_BRK) {
                output->outcome = SR_EXEC_OUTCOME_SIGNAL;
                output->signal_number = SIGILL;
                output->fault_guest_address = data_word;
                output->guest_pc = data_word;
                output->core[15] = data_word;
            } else if (static_landing || dynamic_landing) {
                /* The control target is the architectural interworking value
                   (bit 0 selects Thumb); r15 is the landed instruction
                   address, exactly as the ARM32 signal context reports it. */
                const uint32_t target = dynamic_landing ? (uint32_t)registers[16] : data_word;
                output->outcome = immediate -
                    (dynamic_landing ? SR_EXEC_DYNAMIC_LANDING_BRK_BASE : SR_EXEC_LANDING_BRK_BASE);
                output->control_target = target;
                if (host_pc + 12U <= g_code_end) {
                    memcpy(&output->control_aux, (const void*)(host_pc + 8U),
                           sizeof(output->control_aux));
                }
                output->core[15] = target & ~UINT32_C(1);
                output->guest_pc = target & ~UINT32_C(1);
                output->signal_number = 0U;
                output->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
            } else {
                output->outcome = SR_EXEC_OUTCOME_TRAP;
                output->trap_code = immediate;
                output->instance_id = data_word;
                output->signal_number = 0U;
                output->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
            }
        }
    }
    siglongjmp(g_recovery, 1);
}

static int install_handlers(struct sigaction previous[5]) {
    static const int signals[5] = {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE};
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = capture_signal_state;
    action.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    for (size_t index = 0; index < 5U; ++index) {
        if (sigaction(signals[index], &action, &previous[index]) != 0) {
            while (index != 0U) {
                --index;
                sigaction(signals[index], &previous[index], NULL);
            }
            return -1;
        }
    }
    return 0;
}

static void restore_handlers(const struct sigaction previous[5]) {
    static const int signals[5] = {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE};
    for (size_t index = 0; index < 5U; ++index) sigaction(signals[index], &previous[index], NULL);
}

static int map_pages(uintptr_t window, const struct sr_exec_page_v1* pages, size_t count) {
    const long page_size_value = sysconf(_SC_PAGESIZE);
    if (page_size_value <= 0) return -1;
    const uint64_t page_size = (uint64_t)page_size_value;
    for (size_t index = 0; index < count; ++index) {
        const struct sr_exec_page_v1* page = &pages[index];
        if (page->bytes == NULL || page->size == 0U || page->guest_address % page_size != 0U ||
            page->size % page_size != 0U || (uint64_t)page->guest_address + page->size > UINT64_C(0x100000000)) return -1;
        int final_protection = 0;
        if ((page->permissions & SR_EXEC_PAGE_READ) != 0U) final_protection |= PROT_READ;
        if ((page->permissions & SR_EXEC_PAGE_WRITE) != 0U) final_protection |= PROT_WRITE;
        void* address = (void*)(window + page->guest_address);
        void* mapped = mmap(address, page->size, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mapped != address) return -1;
        memcpy(mapped, page->bytes, page->size);
        if (mprotect(mapped, page->size, final_protection) != 0) return -1;
    }
    return 0;
}

static int capture_and_restore_pages(
    uintptr_t window,
    const struct sr_exec_page_v1* pages,
    size_t page_count,
    struct sr_exec_observation_v1* observation,
    struct sr_exec_memory_change_v1* changes,
    size_t capacity,
    size_t* count) {
    if (*count > UINT32_MAX) return EOVERFLOW;
    observation->memory_change_offset = (uint32_t)*count;
    for (size_t page_index = 0; page_index < page_count; ++page_index) {
        const struct sr_exec_page_v1* page = &pages[page_index];
        uint8_t* mapped = (uint8_t*)(window + page->guest_address);
        /* Most memory templates are loads, and a store ordinarily changes
           only one of the shard's mapped pages.  Avoid a byte-at-a-time scan
           for every unchanged page while preserving exact delta ordering for
           the uncommon changed page. */
        if (memcmp(mapped, page->bytes, page->size) == 0) continue;
        for (size_t offset = 0; offset < page->size; ++offset) {
            if (mapped[offset] == page->bytes[offset]) continue;
            if (*count >= capacity || *count > UINT32_MAX) return ENOSPC;
            changes[*count].guest_address = page->guest_address + (uint32_t)offset;
            changes[*count].value = mapped[offset];
            memset(changes[*count].reserved, 0, sizeof(changes[*count].reserved));
            ++*count;
        }
        if (mprotect(mapped, page->size, PROT_READ | PROT_WRITE) != 0) return errno;
        memcpy(mapped, page->bytes, page->size);
        int protection = 0;
        if ((page->permissions & SR_EXEC_PAGE_READ) != 0U) protection |= PROT_READ;
        if ((page->permissions & SR_EXEC_PAGE_WRITE) != 0U) protection |= PROT_WRITE;
        if (mprotect(mapped, page->size, protection) != 0) return errno;
    }
    if (*count - observation->memory_change_offset > UINT32_MAX) return EOVERFLOW;
    observation->memory_change_count =
        (uint32_t)(*count - observation->memory_change_offset);
    return 0;
}

static void execute_one(
    const void* code_mapping,
    size_t code_size,
    uintptr_t window,
    uint32_t guest_pc,
    uint32_t guest_instruction_size,
    const struct sr_exec_state_v1* state,
    struct sr_exec_observation_v1* observation) {
    struct sr_exec_context_v1 context;
    memset(&context, 0, sizeof(context));
    context.fpscr_image = state->fpscr;
    context.q_flag = state->q_flag;
    context.ge_bits = state->ge_bits;
    context.tpidruro = state->tpidruro;
    context.exclusive_address = state->exclusive_address;
    context.exclusive_value = state->exclusive_value;
    context.errno_slot_address = state->errno_slot_address;
    context.shadow_stack_pointer = state->shadow_stack_pointer;
    context.exclusive_width = state->exclusive_width;
    context.exclusive_valid = state->exclusive_valid;
    memset(observation, 0, sizeof(*observation));
    observation->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    g_observation = observation;
    g_context = &context;
    g_window = window;
    g_code_start = (uintptr_t)code_mapping;
    g_code_end = g_code_start + code_size;
    g_guest_pc = guest_pc;
    /* Signal recovery bypasses the assembly epilogue. Restore the caller's
     * FP environment on both exits so diagnostic execution cannot change the
     * rounding/FZ/DN assumptions of a subsequent independent source oracle. */
    uint64_t host_fpcr, host_fpsr;
    __asm__ volatile("mrs %0, fpcr\n\tmrs %1, fpsr"
                     : "=r"(host_fpcr), "=r"(host_fpsr));
    if (sigsetjmp(g_recovery, 1) == 0) {
        sr_exec_invoke_v1(code_mapping, state, window, &context, observation);
        observation->core[15] = guest_pc + guest_instruction_size;
        observation->guest_pc = guest_pc + guest_instruction_size;
    }
    __asm__ volatile("msr fpcr, %0\n\tmsr fpsr, %1"
                     : : "r"(host_fpcr), "r"(host_fpsr) : "memory");
}

int sr_exec_batch_v1(
    const uint8_t* code,
    size_t code_size,
    uint32_t template_size,
    uint32_t guest_pc,
    uint32_t guest_instruction_size,
    const struct sr_exec_state_v1* states,
    struct sr_exec_observation_v1* observations,
    size_t state_count,
    const struct sr_exec_page_v1* pages,
    size_t page_count,
    struct sr_exec_memory_change_v1* memory_changes,
    size_t memory_change_capacity,
    size_t* memory_change_count) {
    if (code == NULL || code_size < 4U || template_size > code_size ||
        states == NULL || observations == NULL || state_count == 0U ||
        (page_count != 0U && pages == NULL) || memory_change_count == NULL ||
        (memory_change_capacity != 0U && memory_changes == NULL) ||
        (guest_instruction_size != 2U && guest_instruction_size != 4U)) return EINVAL;
    const long host_page_value = sysconf(_SC_PAGESIZE);
    if (host_page_value <= 0) return ENOSYS;
    const size_t host_page = (size_t)host_page_value;
    const size_t code_mapping_size = (code_size + host_page - 1U) & ~(host_page - 1U);
    void* code_mapping = mmap(NULL, code_mapping_size, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code_mapping == MAP_FAILED) return errno;
    memcpy(code_mapping, code, code_size);
    __builtin___clear_cache((char*)code_mapping, (char*)code_mapping + code_size);
    if (mprotect(code_mapping, code_mapping_size, PROT_READ | PROT_EXEC) != 0) {
        const int error = errno;
        munmap(code_mapping, code_mapping_size);
        return error;
    }
    void* window_mapping = mmap(NULL, SR_EXEC_WINDOW_BYTES, PROT_NONE,
                                MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (window_mapping == MAP_FAILED) {
        const int error = errno;
        munmap(code_mapping, code_mapping_size);
        return error;
    }
    if (map_pages((uintptr_t)window_mapping, pages, page_count) != 0) {
        munmap(window_mapping, SR_EXEC_WINDOW_BYTES);
        munmap(code_mapping, code_mapping_size);
        return EINVAL;
    }
    struct sigaction previous[5];
    if (install_handlers(previous) != 0) {
        const int error = errno;
        munmap(window_mapping, SR_EXEC_WINDOW_BYTES);
        munmap(code_mapping, code_mapping_size);
        return error;
    }
    *memory_change_count = 0U;
    int result = 0;
    for (size_t index = 0; index < state_count; ++index) {
        execute_one(code_mapping, code_size, (uintptr_t)window_mapping,
                    guest_pc, guest_instruction_size, &states[index],
                    &observations[index]);
        result = capture_and_restore_pages(
            (uintptr_t)window_mapping, pages, page_count, &observations[index],
            memory_changes, memory_change_capacity, memory_change_count);
        if (result != 0) break;
    }
    restore_handlers(previous);
    munmap(window_mapping, SR_EXEC_WINDOW_BYTES);
    munmap(code_mapping, code_mapping_size);
    return result;
}
