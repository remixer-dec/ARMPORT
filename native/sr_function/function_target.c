#define _GNU_SOURCE
#include "function_target_abi.h"
#include "function_svc_intercept.h"
#include "../sr_runtime/sr_fp_status.h"
#include "../sr_runtime/sr_vfp_layout.h"

#include <asm/sigcontext.h>
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/time.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

/* Standalone qualification runner, without the product runtime. */
__attribute__((weak, visibility("default"))) uint32_t sr_rt_region_cache_enabled = 1;

#ifndef MAP_NORESERVE
#define MAP_NORESERVE 0
#endif

#define SR_FUNCTION_TARGET_MAX_INPUT_BYTES (UINT32_C(128) * UINT32_C(1024) * UINT32_C(1024))
#define SR_FUNCTION_TARGET_MAX_OUTPUT_BYTES (UINT32_C(64) * UINT32_C(1024) * UINT32_C(1024))
#define SR_FUNCTION_TARGET_MAX_VECTORS UINT32_C(4096)
#define SR_FUNCTION_TARGET_MAX_PAGES UINT32_C(65536)
#define SR_FUNCTION_TARGET_MAX_INTERCEPTS UINT32_C(1048576)
#define SR_FUNCTION_TARGET_MAX_EVENTS_PER_VECTOR UINT32_C(32768)

struct mapped_page_v1 {
    const struct sr_function_page_v1* record;
    uint8_t* address;
    const uint8_t* baseline;
    uint8_t* generated_baseline;
    uint8_t* intercepted_baseline;
    uint8_t* shadow;
    bool generated;
    bool guard;
    bool dirty;
    bool file_image;
};

/* One bounded, process-local immutable image. Exact byte comparison protects
   reuse; generator coordinates are not image contents. Each invocation still
   receives private mappings and freshly generated stack/heap state. */
static struct {
    int fd;
    uint8_t* image;
    uint8_t* input;
    size_t size;
    struct sr_function_input_header_v1 header;
} g_image_cache = {.fd = -1};

static void clear_image_cache(void) {
    if (g_image_cache.image != NULL)
        munmap(g_image_cache.image, SR_EXEC_WINDOW_BYTES);
    if (g_image_cache.fd >= 0) close(g_image_cache.fd);
    free(g_image_cache.input);
    g_image_cache.fd = -1;
    g_image_cache.image = g_image_cache.input = NULL;
    g_image_cache.size = 0U;
}

static struct sr_function_input_header_v1 image_header(
    const struct sr_function_input_header_v1* header) {
    struct sr_function_input_header_v1 key = *header;
    key.flags = key.vector_count = 0U;
    key.vector_seed = key.first_vector_index = 0U;
    return key;
}

static bool image_cache_matches(const uint8_t* input, size_t size,
                                const struct sr_function_input_header_v1* header) {
    const struct sr_function_input_header_v1 key = image_header(header);
    return g_image_cache.fd >= 0 && size == g_image_cache.size &&
        memcmp(&key, &g_image_cache.header, sizeof(key)) == 0 &&
        memcmp(input + sizeof(key), g_image_cache.input + sizeof(key),
               size - sizeof(key)) == 0;
}

static void retain_image_cache(const uint8_t* input, size_t size,
                               const struct sr_function_input_header_v1* header,
                               const struct mapped_page_v1* pages) {
    clear_image_cache();
    int fd = memfd_create("sr-function-image", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (fd < 0) return;  /* Optional acceleration; ordinary execution remains. */
    if (ftruncate(fd, SR_EXEC_WINDOW_BYTES) != 0) { close(fd); return; }
    for (uint32_t i = 0U; i < header->page_count; ++i) {
        if (pages[i].guard || pages[i].generated) continue;
        size_t written = 0U;
        while (written < pages[i].record->size) {
            ssize_t n = pwrite(fd, pages[i].baseline + written,
                pages[i].record->size - written,
                (off_t)pages[i].record->guest_address + written);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { close(fd); return; }
            written += (size_t)n;
        }
    }
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK |
              F_SEAL_SEAL) != 0) { close(fd); return; }
    uint8_t* image = mmap(NULL, SR_EXEC_WINDOW_BYTES, PROT_READ,
        MAP_PRIVATE | MAP_NORESERVE, fd, 0);
    if (image == MAP_FAILED) { close(fd); return; }
    uint8_t* saved = malloc(size);
    if (saved == NULL) { munmap(image, SR_EXEC_WINDOW_BYTES); close(fd); return; }
    memcpy(saved, input, size);
    g_image_cache.fd = fd;
    g_image_cache.image = image;
    g_image_cache.input = saved;
    g_image_cache.size = size;
    g_image_cache.header = image_header(header);
}

struct target_run_v1 {
    const struct sr_function_input_header_v1* header;
    const struct sr_function_intercept_v1* source_intercepts;
    const uint32_t* call_returns;
    const struct sr_function_target_intercept_v1* intercepts;
    size_t intercept_count;
    struct mapped_page_v1* pages;
    size_t page_count;
    /* Demand-zero direct guest-page index; unmapped/guard slots stay zero.
       Entries name descriptors, preserving multi-page descriptor boundaries. */
    uint32_t* page_index;
    uint32_t* dirty_pages;
    size_t dirty_count;
    uintptr_t window;
    uint64_t vector_index;
    uint32_t vector_event_base;
    struct sr_exec_context_v1* native_context;
    struct sr_function_result_v1* result;
    struct sr_function_event_v1* events;
    size_t event_count;
    size_t event_capacity;
    struct sr_exec_memory_change_v1* changes;
    size_t change_count;
    size_t change_capacity;
    uint32_t failure_status;
    bool finished;
    const struct sr_function_target_pc_range_v1* pc_map;
    size_t pc_map_count;
    const struct sr_function_target_native_entry_v1* native_entries;
    size_t native_entry_count;
    sigjmp_buf recovery;
};

static const int k_signals[6] = {SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE, SIGVTALRM};
static atomic_flag g_in_use = ATOMIC_FLAG_INIT;
static __thread struct target_run_v1* g_run;
static volatile sig_atomic_t g_coverage_cpu_budget_us;
/* The executed library's guest VFP layout (sr_vfp_layout.h). Results and
   inputs stay in the packed guest view; only the host image differs. */
static uint32_t g_vfp_layout = SR_VFP_LAYOUT_PACKED;

uint32_t sr_function_target_vfp_layout_version_v1(void) { return 1U; }

int sr_function_target_set_vfp_layout_v1(uint32_t layout) {
    if (layout != SR_VFP_LAYOUT_PACKED && layout != SR_VFP_LAYOUT_SCALAR_LANES) return EINVAL;
    g_vfp_layout = layout;
    return 0;
}

uint32_t sr_function_target_coverage_stack_budget_version_v1(void) {
    return 2U;
}

uint32_t sr_function_target_coverage_block_budget_version_v1(void) {
    return 1U;
}

/* A search budget, not an architectural fault or an equivalence observation.
   Bound the complete guide stack range as well as its remaining headroom.
   Dynamic allocations can jump over the low guard or wrap above the fixture;
   neither case supplies usable guide coverage. Ordinary product/source runs
   have no guide budget and retain their fail-closed event-capture checks. */
static bool coverage_stack_budget(struct target_run_v1* run, uint32_t sp) {
    if (g_coverage_cpu_budget_us != 0U &&
        (sp < run->header->stack_low || sp >= run->header->stack_high ||
         sp - run->header->stack_low < UINT32_C(4096) ||
         run->header->stack_high - sp < sizeof(((struct sr_function_event_v1*)0)->stack))) {
        run->failure_status = SR_FUNCTION_COVERAGE_STACK_BUDGET;
        return true;
    }
    return false;
}

int sr_function_target_set_coverage_cpu_budget_v1(uint32_t microseconds) {
    if (microseconds > 10000000U) return EINVAL;
    g_coverage_cpu_budget_us = microseconds;
    return 0;
}

static bool set_coverage_timer(uint32_t microseconds) {
    struct itimerval value = {0};
    value.it_value.tv_sec = microseconds / 1000000U;
    value.it_value.tv_usec = microseconds % 1000000U;
    return setitimer(ITIMER_VIRTUAL, &value, NULL) == 0;
}
static __thread const struct sr_function_target_pc_range_v1* g_pc_map;
static __thread size_t g_pc_map_count;
static __thread const struct sr_function_target_native_entry_v1* g_native_entries;
static __thread size_t g_native_entry_count;
static uint32_t g_failure_context[3];
static uint64_t g_fp_failure_context[3];
static uint32_t g_event_trace[64][3];
static uint32_t g_event_trace_count;

uint32_t sr_function_target_failure_trace_v1(uint32_t* values, size_t capacity) {
    if (values == NULL || capacity < 64U) return 0U;
    const uint32_t count = g_event_trace_count < 64U ? g_event_trace_count : 64U;
    for (uint32_t index = 0U; index < count; ++index) {
        const uint32_t slot = (g_event_trace_count - count + index) & 63U;
        memcpy(values + index * 3U, g_event_trace[slot], sizeof(g_event_trace[slot]));
    }
    return count;
}

/* Local diagnostic side channel only: reason, guest SP, guest target/link.
   It never changes the portable output, result identity or execution policy. */
int sr_function_target_failure_context_v1(uint32_t* values, size_t count) {
    if (values == NULL || count != 3U) return EINVAL;
    memcpy(values, g_failure_context, sizeof(g_failure_context));
    return 0;
}

/* Detailed fault-only FP state for diagnosing an unmaterializable signal
   context. Separate from the stable result ABI and never used for promotion. */
int sr_function_target_fp_failure_context_v1(uint64_t* values, size_t count) {
    if (values == NULL || count != 3U) return EINVAL;
    memcpy(values, g_fp_failure_context, sizeof(g_fp_failure_context));
    return 0;
}

static void internal_failure(struct target_run_v1* run, uint32_t reason,
                             uint32_t sp, uint32_t target) {
    run->failure_status = SR_FUNCTION_INTERNAL_ERROR;
    g_failure_context[0] = reason;
    g_failure_context[1] = sp;
    g_failure_context[2] = target;
}

uint32_t sr_function_target_input_profile_version_v1(void) {
    return 1U;
}

uint32_t sr_function_target_stack_argument_profile_version_v1(void) {
    return 1U;
}

uint32_t sr_function_target_noreturn_boundary_version_v1(void) {
    return 1U;
}

uint32_t sr_function_target_import_veneer_version_v1(void) { return 1U; }
uint32_t sr_function_target_native_thunk_version_v1(void) { return 1U; }

uint32_t sr_function_target_source_image_version_v1(void) { return 1U; }

uint32_t sr_function_target_abi_version_v1(void) {
    return SR_FUNCTION_ABI_VERSION;
}

uint32_t sr_function_target_execution_semantics_version_v1(void) {
    return SR_FUNCTION_EXECUTION_SEMANTICS_VERSION;
}

int sr_function_target_set_pc_map_v1(
    const struct sr_function_target_pc_range_v1* ranges, size_t count) {
    if ((count != 0U && ranges == NULL) || count > SR_FUNCTION_TARGET_MAX_INTERCEPTS) {
        return EINVAL;
    }
    for (size_t index = 0; index < count; ++index) {
        const struct sr_function_target_pc_range_v1* item = &ranges[index];
        if (item->host_start == 0U || item->host_end <= item->host_start ||
            (item->host_start & 3U) != 0U || (item->host_end & 3U) != 0U ||
            (item->fault_alignment != 1U && item->fault_alignment != 2U &&
             item->fault_alignment != 4U && item->fault_alignment != 8U &&
             item->fault_alignment != 16U && item->fault_alignment != 32U) ||
            (index != 0U && ranges[index - 1U].host_end > item->host_start)) {
            return EINVAL;
        }
    }
    g_pc_map = ranges;
    g_pc_map_count = count;
    return 0;
}

int sr_function_target_set_native_entries_v1(
    const struct sr_function_target_native_entry_v1* entries, size_t count) {
    if ((count != 0U && entries == NULL) || count > SR_FUNCTION_TARGET_MAX_INTERCEPTS)
        return EINVAL;
    for (size_t index = 0; index < count; ++index) {
        const struct sr_function_target_native_entry_v1* item = &entries[index];
        if (item->host_address == 0U || (item->host_address & 3U) != 0U ||
            (item->isa != 1U && item->isa != 2U) ||
            (item->guest_address & (item->isa == 1U ? 3U : 1U)) != 0U ||
            (index != 0U && (entries[index - 1U].guest_address > item->guest_address ||
              (entries[index - 1U].guest_address == item->guest_address &&
               entries[index - 1U].isa >= item->isa)))) return EINVAL;
    }
    g_native_entries = entries;
    g_native_entry_count = count;
    return 0;
}

static uintptr_t native_destination(const struct target_run_v1* run, uint32_t target) {
    const uint32_t address = target & ~UINT32_C(1);
    const uint32_t isa = (target & 1U) != 0U ? 2U : 1U;
    size_t low = 0U, high = run->native_entry_count;
    while (low < high) {
        size_t middle = low + (high - low) / 2U;
        const struct sr_function_target_native_entry_v1* item = &run->native_entries[middle];
        if (item->guest_address < address ||
            (item->guest_address == address && item->isa < isa)) low = middle + 1U;
        else high = middle;
    }
    if (low < run->native_entry_count && run->native_entries[low].guest_address == address &&
        run->native_entries[low].isa == isa) return run->native_entries[low].host_address;
    return 0U;
}

static int patch_boundaries(
    const uintptr_t* addresses, const uint32_t* originals,
    const uint8_t* active, size_t count) {
    if ((count != 0U && (addresses == NULL || active == NULL)) ||
        count > SR_FUNCTION_TARGET_MAX_INTERCEPTS) return EINVAL;
    const uint32_t nop = UINT32_C(0xd503201f);
    const uint32_t brk = UINT32_C(0xd4200000) |
        (SR_FUNCTION_TARGET_BRK_IMMEDIATE << 5U);
    for (size_t index = 0; index < count; ++index) {
        uint32_t instruction = 0U;
        if (addresses[index] == 0U || (addresses[index] & 3U) != 0U ||
            active[index] > 1U ||
            (index != 0U && addresses[index - 1U] >= addresses[index])) return EINVAL;
        memcpy(&instruction, (const void*)addresses[index], sizeof(instruction));
        const uint32_t original = originals == NULL ? nop : originals[index];
        if (original == brk || (instruction != original && instruction != brk)) return EINVAL;
    }
    const long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) return ENOSYS;
    const uintptr_t page_size = (uintptr_t)page_value;
    size_t first = 0U;
    while (first < count) {
        const uintptr_t page = addresses[first] & ~(page_size - 1U);
        size_t last = first + 1U;
        while (last < count && (addresses[last] & ~(page_size - 1U)) == page) ++last;
        if (mprotect((void*)page, page_size, PROT_READ | PROT_WRITE) != 0) return errno;
        for (size_t index = first; index < last; ++index) {
            const uint32_t instruction = active[index] != 0U
                ? (originals == NULL ? nop : originals[index]) : brk;
            memcpy((void*)addresses[index], &instruction, sizeof(instruction));
        }
        __builtin___clear_cache((char*)page, (char*)(page + page_size));
        if (mprotect((void*)page, page_size, PROT_READ | PROT_EXEC) != 0) return errno;
        first = last;
    }
    return 0;
}

int sr_function_target_patch_entries_v1(
    const uintptr_t* addresses, const uint8_t* active, size_t count) {
    return patch_boundaries(addresses, NULL, active, count);
}

int sr_function_target_patch_continuations_v1(
    const uintptr_t* addresses, const uint32_t* originals,
    const uint8_t* active, size_t count) {
    if (count != 0U && originals == NULL) return EINVAL;
    return patch_boundaries(addresses, originals, active, count);
}

static uint64_t elapsed_nanoseconds(const struct timespec* begin,
                                    const struct timespec* end) {
    return (uint64_t)(end->tv_sec - begin->tv_sec) * UINT64_C(1000000000) +
        (uint64_t)end->tv_nsec - (uint64_t)begin->tv_nsec;
}

static bool range_fits(size_t total, uint32_t offset, uint64_t count, size_t size) {
    const uint64_t bytes = count * size;
    return offset <= total && bytes <= total - offset;
}

static const struct fpsimd_context* find_fpsimd_const(const ucontext_t* context) {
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

static struct fpsimd_context* find_fpsimd(ucontext_t* context) {
    return (struct fpsimd_context*)find_fpsimd_const(context);
}

static int page_protection(uint32_t permissions) {
    int protection = 0;
    if ((permissions & SR_FUNCTION_PAGE_READ) != 0U) protection |= PROT_READ;
    if ((permissions & SR_FUNCTION_PAGE_WRITE) != 0U) protection |= PROT_WRITE;
    return protection;
}

static int tracked_page_protection(uint32_t permissions) {
    return page_protection(permissions & ~SR_FUNCTION_PAGE_WRITE);
}

static void queue_dirty_page(struct target_run_v1* run, uint32_t index) {
    size_t slot = run->dirty_count++;
    while (slot != 0U) {
        const size_t parent = (slot - 1U) / 2U;
        if (run->dirty_pages[parent] <= index) break;
        run->dirty_pages[slot] = run->dirty_pages[parent];
        slot = parent;
    }
    run->dirty_pages[slot] = index;
}

static uint32_t pop_dirty_page(struct target_run_v1* run) {
    const uint32_t first = run->dirty_pages[0];
    const uint32_t last = run->dirty_pages[--run->dirty_count];
    size_t slot = 0U;
    while (slot * 2U + 1U < run->dirty_count) {
        size_t child = slot * 2U + 1U;
        if (child + 1U < run->dirty_count &&
            run->dirty_pages[child + 1U] < run->dirty_pages[child]) ++child;
        if (last <= run->dirty_pages[child]) break;
        run->dirty_pages[slot] = run->dirty_pages[child];
        slot = child;
    }
    if (run->dirty_count != 0U) run->dirty_pages[slot] = last;
    return first;
}

static bool admit_tracked_write(struct target_run_v1* run, int signal_number,
                                const siginfo_t* info) {
    if (signal_number != SIGSEGV || info == NULL) return false;
    const uintptr_t fault = (uintptr_t)info->si_addr;
    if (fault < run->window || (uint64_t)(fault - run->window) >= UINT64_C(0x100000000))
        return false;
    const uint32_t indexed = run->page_index[(fault - run->window) >> 12U];
    if (indexed != 0U) {
        struct mapped_page_v1* page = &run->pages[indexed - 1U];
        if ((page->record->permissions & SR_FUNCTION_PAGE_WRITE) == 0U || page->dirty ||
            fault < (uintptr_t)page->address ||
            fault >= (uintptr_t)page->address + page->record->size) return false;
        if (mprotect(page->address, page->record->size,
                     page_protection(page->record->permissions)) != 0) return false;
        page->dirty = true;
        queue_dirty_page(run, indexed - 1U);
        return true;
    }
    return false;
}

static struct mapped_page_v1* containing_page(struct target_run_v1* run,
                                               uint32_t address,
                                               uint32_t size,
                                               uint32_t permission) {
    const uint64_t end = (uint64_t)address + size;
    const uint32_t indexed = run->page_index[address >> 12U];
    if (indexed != 0U) {
        struct mapped_page_v1* page = &run->pages[indexed - 1U];
        const uint64_t low = page->record->guest_address;
        const uint64_t high = low + page->record->size;
        if (address >= low && end <= high &&
            (page->record->permissions & permission) == permission) return page;
    }
    return NULL;
}

static bool read_guest_bytes(struct target_run_v1* run, uint32_t address,
                             uint8_t* output, uint32_t size) {
    uint32_t copied = 0U;
    while (copied != size) {
        struct mapped_page_v1* page = containing_page(
            run, address + copied, 1U, SR_FUNCTION_PAGE_READ);
        if (page == NULL) return false;
        const uint32_t offset = address + copied - page->record->guest_address;
        uint32_t available = page->record->size - offset;
        if (available > size - copied) available = size - copied;
        memcpy(output + copied, page->address + offset, available);
        copied += available;
    }
    return true;
}

static bool capture_changes(struct target_run_v1* run) {
    /* Heap order keeps the existing ascending guest-address byte/event
       contract, without scanning every clean image page at every call. */
    while (run->dirty_count != 0U) {
        const uint32_t page_index = pop_dirty_page(run);
        struct mapped_page_v1* page = &run->pages[page_index];
        if ((page->record->permissions & SR_FUNCTION_PAGE_WRITE) == 0U || !page->dirty) continue;
        if (memcmp(page->address, page->shadow, page->record->size) != 0) {
            for (uint32_t offset = 0U; offset < page->record->size; ++offset) {
                if (page->address[offset] == page->shadow[offset]) continue;
                if (run->change_count == run->change_capacity) return false;
                struct sr_exec_memory_change_v1* change =
                    &run->changes[run->change_count++];
                memset(change, 0, sizeof(*change));
                change->guest_address = page->record->guest_address + offset;
                change->value = page->address[offset];
                page->shadow[offset] = page->address[offset];
            }
        }
        page->dirty = false;
        if (mprotect(page->address, page->record->size,
                     tracked_page_protection(page->record->permissions)) != 0) return false;
    }
    return true;
}

static void fp_context_failure(const struct sr_exec_context_v1* native,
                               const ucontext_t* context, uint32_t reason) {
    if (g_run != NULL) g_run->failure_status = SR_FUNCTION_INTERNAL_ERROR;
    /* The local diagnostic side channel reports reason, saved FP mode, and
       guest SP. Never abort from a signal handler when this invariant fails. */
    g_failure_context[0] = reason;
    g_failure_context[1] = native->reserved;
    g_failure_context[2] = (uint32_t)context->uc_mcontext.regs[27];
    g_fp_failure_context[0] = native->reserved;
    g_fp_failure_context[1] = context->uc_mcontext.regs[14];
    g_fp_failure_context[2] = context->uc_mcontext.regs[17];
}

static bool state_from_context(const ucontext_t* context,
                               const struct sr_exec_context_v1* native,
                               struct sr_exec_state_v1* state) {
    const unsigned long long* registers = context->uc_mcontext.regs;
    memset(state, 0, sizeof(*state));
    state->core[0] = (uint32_t)registers[0];
    state->core[1] = (uint32_t)registers[1];
    state->core[2] = (uint32_t)registers[2];
    state->core[3] = (uint32_t)registers[3];
    for (size_t index = 0; index < 8U; ++index) {
        state->core[4U + index] = (uint32_t)registers[19U + index];
    }
    state->core[12] = (uint32_t)registers[9];
    state->core[13] = (uint32_t)registers[27];
    state->core[14] = (uint32_t)registers[10];
    state->nzcv = (uint32_t)((context->uc_mcontext.pstate >> 28U) & UINT64_C(15));
    state->fpscr = native->fpscr_image;
    state->q_flag = native->q_flag;
    state->ge_bits = native->ge_bits;
    state->tpidruro = native->tpidruro;
    state->exclusive_address = native->exclusive_address;
    state->exclusive_value = native->exclusive_value;
    state->errno_slot_address = native->errno_slot_address;
    state->shadow_stack_pointer = native->shadow_stack_pointer;
    state->exclusive_width = native->exclusive_width;
    state->exclusive_valid = native->exclusive_valid;
    const struct fpsimd_context* fpsimd = find_fpsimd_const(context);
    if (fpsimd == NULL && native->reserved != 0U) {
        fp_context_failure(native, context, 9U);
        return false;
    }
    if (fpsimd != NULL) {
        memcpy(state->vectors, fpsimd->vregs, sizeof(state->vectors));
        sr_vfp_guest_view(state->vectors, g_vfp_layout);
        state->fpscr = sr_fp_status_materialized(state->fpscr, fpsimd->fpsr, native->reserved);
        if (!sr_fp_lanes_materialized(state->vectors, fpsimd->vregs,
                registers[14], registers[17], native->reserved)) {
            fp_context_failure(native, context, 10U);
            return false;
        }
    }
    return true;
}

static bool state_to_context(const struct sr_exec_state_v1* state,
                             ucontext_t* context) {
    unsigned long long* registers = context->uc_mcontext.regs;
    registers[0] = state->core[0];
    registers[1] = state->core[1];
    registers[2] = state->core[2];
    registers[3] = state->core[3];
    for (size_t index = 0; index < 8U; ++index) {
        registers[19U + index] = state->core[4U + index];
    }
    registers[9] = state->core[12];
    registers[27] = state->core[13];
    registers[10] = state->core[14];
    context->uc_mcontext.pstate =
        (context->uc_mcontext.pstate & ~(UINT64_C(15) << 28U)) |
        ((uint64_t)state->nzcv << 28U);
    struct fpsimd_context* fpsimd = find_fpsimd(context);
    if (fpsimd == NULL) return false;
    memcpy(fpsimd->vregs, state->vectors, sizeof(state->vectors));
    sr_vfp_host_image((uint8_t*)fpsimd->vregs, g_vfp_layout);
    return true;
}

static bool observation_from_context(const ucontext_t* context, uint32_t guest_pc,
                                     struct sr_exec_observation_v1* output) {
    struct sr_exec_state_v1 state;
    if (!state_from_context(context, g_run->native_context, &state)) return false;
    memset(output, 0, sizeof(*output));
    memcpy(output->core, state.core, sizeof(state.core));
    output->core[15] = guest_pc;
    output->nzcv = state.nzcv;
    output->fpscr = state.fpscr;
    output->q_flag = state.q_flag;
    output->ge_bits = state.ge_bits;
    memcpy(output->vectors, state.vectors, sizeof(output->vectors));
    output->guest_pc = guest_pc;
    output->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    return true;
}

static const struct sr_function_target_intercept_v1* find_target_intercept(
    const struct target_run_v1* run, uintptr_t host_pc, uintptr_t host_return) {
    size_t low = 0U;
    size_t high = run->intercept_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2U;
        if (run->intercepts[middle].host_address < host_pc) low = middle + 1U;
        else high = middle;
    }
    const struct sr_function_target_intercept_v1* fallback = NULL;
    while (low < run->intercept_count &&
           run->intercepts[low].host_address == host_pc) {
        const struct sr_function_target_intercept_v1* item = &run->intercepts[low++];
        if (item->caller_return_address == host_return) return item;
        if (item->caller_return_address == 0U) fallback = item;
    }
    return fallback;
}

static bool known_call_return(const struct target_run_v1* run, uint32_t address) {
    size_t low = 0U;
    size_t high = run->header->call_return_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2U;
        if (run->call_returns[middle] < address) low = middle + 1U;
        else high = middle;
    }
    return low < run->header->call_return_count && run->call_returns[low] == address;
}

static const struct sr_function_intercept_v1* resolve_dynamic_boundary(
    const struct target_run_v1* run, uint32_t target) {
    /* Resolve the execution address/state exactly as the source runner does.
       The record's target is its canonical event label, not a lookup key:
       aliases may have a different label without changing where ARM executes.
       Input validation establishes strict key ordering once per batch. */
    const uint32_t address = target & ~UINT32_C(1);
    const uint32_t isa = (target & 1U) != 0U ? 2U : 1U;
    if (isa == 1U && (address & 3U) != 0U) return NULL;
    size_t low = 0U, high = run->header->intercept_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2U;
        const struct sr_function_intercept_v1* item = &run->source_intercepts[middle];
        const uint32_t pc = item->guest_address & ~UINT32_C(1);
        if (pc < address || (pc == address && item->isa < isa)) low = middle + 1U;
        else high = middle;
    }
    if (low < run->header->intercept_count) {
        const struct sr_function_intercept_v1* item = &run->source_intercepts[low];
        if ((item->guest_address & ~UINT32_C(1)) == address && item->isa == isa) {
            if (item->kind == SR_FUNCTION_INTERCEPT_FUNCTION ||
                item->kind == SR_FUNCTION_INTERCEPT_IMPORT ||
                item->kind == SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN ||
                item->kind == SR_FUNCTION_INTERCEPT_IMPORT_NORETURN ||
                item->kind == SR_FUNCTION_INTERCEPT_SENTINEL) return item;
            return NULL;
        }
        /* The source's dual-ISA terminal trap accepts either execution state,
           unlike callable boundaries. Strict ordering bounds these checks. */
        if ((item->guest_address & ~UINT32_C(1)) == address &&
            item->kind == SR_FUNCTION_INTERCEPT_SENTINEL) return item;
    }
    if (low != 0U) {
        const struct sr_function_intercept_v1* item = &run->source_intercepts[low - 1U];
        if ((item->guest_address & ~UINT32_C(1)) == address &&
            item->kind == SR_FUNCTION_INTERCEPT_SENTINEL) return item;
    }
    return NULL;
}

static bool append_return_event(struct target_run_v1* run, uint32_t event_target);

static uint32_t mapped_guest_pc(
    const struct target_run_v1* run, uintptr_t host_pc, uint32_t* fault_alignment) {
    size_t low = 0U;
    size_t high = run->pc_map_count;
    while (low < high) {
        const size_t middle = low + (high - low) / 2U;
        if (run->pc_map[middle].host_end <= host_pc) low = middle + 1U;
        else high = middle;
    }
    if (low < run->pc_map_count && run->pc_map[low].host_start <= host_pc &&
        host_pc < run->pc_map[low].host_end) {
        *fault_alignment = run->pc_map[low].fault_alignment;
        return run->pc_map[low].guest_pc;
    }
    return SR_EXEC_INVALID_GUEST_ADDRESS;
}

static void finish_with_signal(int signal_number, siginfo_t* info,
                               ucontext_t* context) {
    struct target_run_v1* run = g_run;
    const uintptr_t host_pc = (uintptr_t)context->uc_mcontext.pc;
    uint32_t fault_alignment = 1U;
    const uint32_t guest_pc = mapped_guest_pc(run, host_pc, &fault_alignment);
    uint32_t instruction = 0U;
    memcpy(&instruction, (const void*)host_pc, sizeof(instruction));
    if (!observation_from_context(context, guest_pc, &run->result->final_observation))
        siglongjmp(run->recovery, 1);
    struct sr_exec_observation_v1* output = &run->result->final_observation;
    output->outcome = SR_EXEC_OUTCOME_SIGNAL;
    output->signal_number = (uint32_t)signal_number;
    if (info != NULL) {
        const uintptr_t fault = (uintptr_t)info->si_addr;
        const uintptr_t offset = fault - run->window;
        /* A positive folded displacement can enter the reserved high guard.
         * Its low 32 bits are the guest address in the inaccessible null
         * guard. Only a mapped guest memory fault can use this conversion. */
        const bool guest_memory_fault = guest_pc != SR_EXEC_INVALID_GUEST_ADDRESS &&
            (signal_number == SIGSEGV || signal_number == SIGBUS);
        if (fault >= run->window &&
            (offset <= UINT32_MAX || (guest_memory_fault && offset < SR_EXEC_WINDOW_BYTES))) {
            output->fault_guest_address = (uint32_t)offset;
            if (signal_number == SIGSEGV && fault_alignment > 1U &&
                (output->fault_guest_address & (fault_alignment - 1U)) != 0U) {
                output->signal_number = SIGBUS;
            }
        }
    }
    if (signal_number == SIGTRAP &&
        (instruction & UINT32_C(0xffe0001f)) == UINT32_C(0xd4200000)) {
        uint32_t data_word = SR_EXEC_INVALID_GUEST_ADDRESS;
        const bool mapped_alignment =
            ((instruction >> 5U) & UINT32_C(0xffff)) == SR_EXEC_MAPPED_ALIGNMENT_BRK;
        if (mapped_alignment) data_word = guest_pc;
        else memcpy(&data_word, (const void*)(host_pc + 4U), sizeof(data_word));
        if ((mapped_alignment || ((instruction >> 5U) & UINT32_C(0xffff)) == SR_EXEC_ALIGNMENT_BRK) &&
            context->uc_mcontext.regs[12] >= run->window &&
            context->uc_mcontext.regs[12] - run->window <= UINT32_MAX) {
            output->outcome = SR_EXEC_OUTCOME_SIGNAL;
            output->signal_number = SIGBUS;
            output->fault_guest_address = (uint32_t)(context->uc_mcontext.regs[12] - run->window);
            output->guest_pc = data_word;
            output->core[15] = data_word;
        } else if (((instruction >> 5U) & UINT32_C(0xffff)) == SR_EXEC_UNDEFINED_BRK) {
            output->outcome = SR_EXEC_OUTCOME_SIGNAL;
            output->signal_number = SIGILL;
            output->fault_guest_address = data_word;
            output->guest_pc = data_word;
            output->core[15] = data_word;
        } else {
            output->outcome = SR_EXEC_OUTCOME_TRAP;
            output->trap_code = (instruction >> 5U) & UINT32_C(0xffff);
            output->instance_id = data_word;
            output->guest_pc = data_word;
            output->core[15] = data_word;
            output->signal_number = 0U;
            output->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
        }
    }
    const size_t before = run->change_count;
    if (!capture_changes(run)) {
        run->failure_status = SR_FUNCTION_OUTPUT_LIMIT;
    } else {
        run->result->final_memory_change_offset = (uint32_t)before;
        output->memory_change_offset = (uint32_t)before;
        output->memory_change_count = (uint32_t)(run->change_count - before);
    }
    run->finished = true;
    siglongjmp(run->recovery, 1);
}

static bool finish_dynamic_fetch_fault(struct target_run_v1* run, uint32_t target,
                                       ucontext_t* context) {
    const uint32_t address = target & ~UINT32_C(1);
    /* Qualified native A32 profile: an exchange destination with low bits
       10 faults on PC alignment before translation/fetch permissions. Thumb
       bit 1 is part of the halfword address, not an alignment fault. Aligned
       executable but untranslated destinations remain unsupported, including
       fetches spanning an executable descriptor's end. */
    const bool a32_alignment_fault = (target & 3U) == 2U;
    if (!a32_alignment_fault &&
        containing_page(run, address, 1U, SR_FUNCTION_PAGE_EXECUTE) != NULL) return false;
    if (!observation_from_context(context, address, &run->result->final_observation))
        siglongjmp(run->recovery, 1);
    struct sr_exec_observation_v1* output = &run->result->final_observation;
    output->outcome = SR_EXEC_OUTCOME_SIGNAL;
    output->signal_number = a32_alignment_fault ? SIGBUS : SIGSEGV;
    output->fault_guest_address = address;
    const size_t before = run->change_count;
    if (!capture_changes(run)) {
        run->failure_status = SR_FUNCTION_OUTPUT_LIMIT;
    } else {
        run->result->final_memory_change_offset = (uint32_t)before;
        output->memory_change_offset = (uint32_t)before;
        output->memory_change_count = (uint32_t)(run->change_count - before);
        run->finished = true;
    }
    siglongjmp(run->recovery, 1);
    return true;
}

static void capture_target_signal(int signal_number, siginfo_t* info,
                                  void* raw_context) {
    ucontext_t* context = (ucontext_t*)raw_context;
    struct target_run_v1* run = g_run;
    if (run == NULL) return;
    if (signal_number == SIGVTALRM && g_coverage_cpu_budget_us != 0U) {
        run->failure_status = SR_FUNCTION_COVERAGE_CPU_BUDGET;
        siglongjmp(run->recovery, 1);
    }
    if (admit_tracked_write(run, signal_number, info)) return;
    const uintptr_t host_pc = (uintptr_t)context->uc_mcontext.pc;
    const struct sr_function_target_intercept_v1* intercept =
        signal_number == SIGTRAP ? find_target_intercept(
            run, host_pc, (uintptr_t)context->uc_mcontext.regs[30]) : NULL;
    if (intercept == NULL) {
        uint32_t instruction = 0U;
        if (signal_number == SIGTRAP) {
            memcpy(&instruction, (const void*)host_pc, sizeof(instruction));
        }
        if (g_coverage_cpu_budget_us != 0U && instruction ==
                (UINT32_C(0xd4200000) | (SR_FUNCTION_COVERAGE_BLOCK_BUDGET_BRK << 5U))) {
            run->failure_status = SR_FUNCTION_COVERAGE_BLOCK_BUDGET;
            siglongjmp(run->recovery, 1);
        }
        if (instruction == (UINT32_C(0xd4200000) |
                (SR_FUNCTION_TARGET_BRK_IMMEDIATE << 5U))) {
            internal_failure(run, 1U, (uint32_t)context->uc_mcontext.regs[27],
                             (uint32_t)context->uc_mcontext.regs[16]);
            siglongjmp(run->recovery, 1);
        }
        finish_with_signal(signal_number, info, context);
        return;
    }
    uint32_t effective_kind = intercept->kind;
    uint32_t event_target = intercept->target;
    if ((intercept->flags & SR_FUNCTION_TARGET_NATIVE_THUNK) != 0U) {
        const uintptr_t destination = native_destination(run, intercept->target);
        if (destination == 0U || resolve_dynamic_boundary(run, intercept->target) != NULL) {
            internal_failure(run, 4U, (uint32_t)context->uc_mcontext.regs[27], intercept->target);
            siglongjmp(run->recovery, 1);
        }
        if ((intercept->flags & SR_FUNCTION_TARGET_IMPORT_VENEER_R12) != 0U)
            context->uc_mcontext.regs[9] = intercept->reserved;
        context->uc_mcontext.pc = destination;
        return;
    }
    if ((intercept->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U) {
        const uint32_t target = (uint32_t)context->uc_mcontext.regs[16];
        const struct sr_function_intercept_v1* boundary = resolve_dynamic_boundary(run, target);
        if (boundary == NULL) {
            const uintptr_t destination = native_destination(run, target);
            if (destination != 0U) {
                /* Exact declared entry only. Keep guest state and the physical
                   host link intact; native code performs the call's effects. */
                context->uc_mcontext.pc = destination;
                return;
            }
            if (!finish_dynamic_fetch_fault(run, target, context)) {
                internal_failure(run, 4U, (uint32_t)context->uc_mcontext.regs[27], target);
            }
            siglongjmp(run->recovery, 1);
        }
        effective_kind = boundary->kind;
        event_target = boundary->target;
        if (effective_kind == SR_FUNCTION_INTERCEPT_SENTINEL) {
            /* Capture the architectural destination state, then use the same
               return publication/limits as a native wrapper return. Never
               apply a callee, inspect LR or resume a terminal transfer. */
            if (!observation_from_context(context, target & ~UINT32_C(1),
                                          &run->result->final_observation))
                siglongjmp(run->recovery, 1);
            run->finished = append_return_event(run, event_target);
            siglongjmp(run->recovery, 1);
        }
    }
    if (run->event_count - run->vector_event_base >= run->header->max_events_per_vector ||
        run->event_count == run->event_capacity) {
        run->failure_status =
            run->event_count - run->vector_event_base >= run->header->max_events_per_vector
            ? SR_FUNCTION_EVENT_LIMIT : SR_FUNCTION_OUTPUT_LIMIT;
        siglongjmp(run->recovery, 1);
    }
    struct sr_exec_state_v1 state;
    if ((intercept->flags & SR_FUNCTION_TARGET_IMPORT_VENEER_R12) != 0U)
        context->uc_mcontext.regs[9] = intercept->reserved;
    if (!state_from_context(context, run->native_context, &state))
        siglongjmp(run->recovery, 1);
    struct sr_function_event_v1* event = &run->events[run->event_count];
    memset(event, 0, sizeof(*event));
    event->vector_index = run->vector_index;
    event->event_index = (uint32_t)(run->event_count - run->vector_event_base);
    event->target = event_target;
    memcpy(event->arguments, state.core, sizeof(event->arguments));
    event->sp = state.core[13];
    event->nzcv = state.nzcv;
    if (coverage_stack_budget(run, event->sp)) siglongjmp(run->recovery, 1);
    if (!read_guest_bytes(run, event->sp, event->stack, sizeof(event->stack))) {
        internal_failure(run, 2U, event->sp, event->target);
        siglongjmp(run->recovery, 1);
    }
    event->memory_change_offset = (uint32_t)run->change_count;
    if (!capture_changes(run)) {
        run->failure_status = SR_FUNCTION_OUTPUT_LIMIT;
        siglongjmp(run->recovery, 1);
    }
    event->memory_change_count =
        (uint32_t)run->change_count - event->memory_change_offset;
    const uint32_t link = state.core[14];
    if (effective_kind == SR_FUNCTION_INTERCEPT_SVC) {
        event->kind = SR_FUNCTION_EVENT_SVC;
        event->resume_address = intercept->resume_address;
    } else if (effective_kind == SR_FUNCTION_INTERCEPT_IMPORT ||
               effective_kind == SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) {
        if (link != run->header->return_sentinel && !known_call_return(run, link)) {
            internal_failure(run, 3U, event->sp, link);
            siglongjmp(run->recovery, 1);
        }
        event->kind = SR_FUNCTION_EVENT_IMPORT;
        event->resume_address = link;
    } else if (effective_kind == SR_FUNCTION_INTERCEPT_FUNCTION ||
               effective_kind == SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN) {
        if (link == run->header->return_sentinel) event->kind = SR_FUNCTION_EVENT_TAIL_CALL;
        else if (known_call_return(run, link)) event->kind = SR_FUNCTION_EVENT_CALL;
        else {
            internal_failure(run, 3U, event->sp, link);
            siglongjmp(run->recovery, 1);
        }
        event->resume_address = link;
    } else {
        internal_failure(run, 5U, event->sp, event->target);
        siglongjmp(run->recovery, 1);
    }
    uint32_t* trace = g_event_trace[g_event_trace_count++ & 63U];
    trace[0] = event->event_index;
    trace[1] = event->kind;
    trace[2] = event->target;
    ++run->event_count;
    if (effective_kind == SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN ||
        effective_kind == SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) {
        /* The opaque callee never returns normally. End at its boundary,
           before callee effects/unwinding; never fabricate a RETURN event.
           This says nothing about callee-body or exception-handler behavior. */
        event->resume_address = 0U;
        const uint32_t destination = (intercept->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U
            ? (uint32_t)context->uc_mcontext.regs[16] : intercept->guest_address;
        if (!observation_from_context(context, destination & ~UINT32_C(1),
                                      &run->result->final_observation))
            siglongjmp(run->recovery, 1);
        run->result->final_observation.outcome = SR_EXEC_OUTCOME_CALL;
        run->result->final_observation.signal_number = 0U;
        run->result->final_observation.trap_code = 0U;
        run->result->final_observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
        run->result->final_observation.memory_change_offset = event->memory_change_offset;
        run->result->final_observation.memory_change_count = event->memory_change_count;
        run->result->final_memory_change_offset = event->memory_change_offset;
        run->finished = true;
        siglongjmp(run->recovery, 1);
    }
    uintptr_t continuation_frame = 0U;
    uint64_t saved_frame[3] = {0U, 0U, 0U};
    if ((intercept->flags & SR_FUNCTION_TARGET_CONTINUATION_FRAME) != 0U) {
        /* sr_fc_ has no entry prologue. Its body would return through the
           current SR frame, not the physical link of the last BL. Only model
           that return when the architectural link matches this activation.
           Other shapes remain unqualified; never invent a guest resume PC. */
        continuation_frame = (uintptr_t)context->uc_mcontext.regs[29];
        if (continuation_frame == 0U || (continuation_frame & 15U) != 0U ||
            continuation_frame != (uintptr_t)context->uc_mcontext.sp) {
            internal_failure(run, 8U, event->sp, link);
            siglongjmp(run->recovery, 1);
        }
        memcpy(saved_frame, (const void*)continuation_frame, sizeof(saved_frame));
        if ((uint32_t)saved_frame[2] != link || saved_frame[1] == 0U ||
            (saved_frame[1] & 3U) != 0U) {
            internal_failure(run, 8U, event->sp, link);
            siglongjmp(run->recovery, 1);
        }
    }
    if (sr_apply_abstract_callee_v1(
            run->header->vector_seed, run->vector_index, event->event_index,
            event->kind, event->target, &state) != 0 ||
        !state_to_context(&state, context)) {
        internal_failure(run, 6U, event->sp, event->target);
        siglongjmp(run->recovery, 1);
    }
    if (continuation_frame != 0U) {
        context->uc_mcontext.regs[29] = saved_frame[0];
        context->uc_mcontext.regs[30] = saved_frame[1];
        context->uc_mcontext.sp = continuation_frame + 32U;
    }
    context->uc_mcontext.pc = context->uc_mcontext.regs[30];
}

static bool install_handlers(struct sigaction previous[6]) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = capture_target_signal;
    action.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    const size_t count = g_coverage_cpu_budget_us != 0U ? 6U : 5U;
    for (size_t index = 0; index < count; ++index) {
        if (sigaction(k_signals[index], &action, &previous[index]) != 0) {
            while (index != 0U) {
                --index;
                sigaction(k_signals[index], &previous[index], NULL);
            }
            return false;
        }
    }
    return true;
}

static void restore_handlers(const struct sigaction previous[6]) {
    const size_t count = g_coverage_cpu_budget_us != 0U ? 6U : 5U;
    for (size_t index = 0; index < count; ++index) {
        sigaction(k_signals[index], &previous[index], NULL);
    }
}

__attribute__((noinline))
static void release_pages(struct mapped_page_v1* pages, size_t count) {
    if (pages == NULL) return;
    for (size_t index = 0; index < count; ++index) {
        free(pages[index].generated_baseline);
        free(pages[index].intercepted_baseline);
        free(pages[index].shadow);
    }
    free(pages);
}

static bool map_pages(const uint8_t* input, size_t input_size,
                      const struct sr_function_input_header_v1* header,
                      uintptr_t window, bool cached, struct mapped_page_v1** output) {
    const struct sr_function_page_v1* records =
        (const struct sr_function_page_v1*)(input + header->pages_offset);
    struct mapped_page_v1* pages = calloc(header->page_count, sizeof(*pages));
    if (pages == NULL) return false;
    const long page_value = sysconf(_SC_PAGESIZE);
    if (page_value <= 0) { free(pages); return false; }
    uint64_t previous_end = 0U;
    uint64_t stack_generated = 0U;
    uint64_t heap_generated = 0U;
    for (uint32_t index = 0U; index < header->page_count; ++index) {
        const struct sr_function_page_v1* record = &records[index];
        const uint64_t end = (uint64_t)record->guest_address + record->size;
        const bool generated = record->content_offset == SR_FUNCTION_GENERATED_CONTENT;
        const bool guard = record->content_offset == SR_FUNCTION_GUARD_CONTENT;
        if (record->size == 0U || record->guest_address % (uint32_t)page_value != 0U ||
            record->size % (uint32_t)page_value != 0U || end > UINT64_C(0x100000000) ||
            record->guest_address < previous_end ||
            (record->permissions & ~(uint32_t)(SR_FUNCTION_PAGE_READ |
                SR_FUNCTION_PAGE_WRITE | SR_FUNCTION_PAGE_EXECUTE)) != 0U ||
            (guard ? (record->permissions != 0U ||
                 record->guest_address < UINT32_C(0x00010000))
             : record->permissions == 0U) ||
            (!generated && (record->content_offset < header->data_offset ||
                !range_fits(input_size, record->content_offset, record->size, 1U)) &&
                !guard)) {
            release_pages(pages, header->page_count);
            return false;
        }
        previous_end = end;
        pages[index].record = record;
        pages[index].generated = generated;
        pages[index].guard = guard;
        pages[index].address = (uint8_t*)(window + record->guest_address);
        if (guard) continue;
        if (generated) {
            pages[index].generated_baseline = malloc(record->size);
            pages[index].baseline = pages[index].generated_baseline;
        } else {
            /* Input storage lives until the batch returns. Immutable image
               baselines need neither another copy nor an owned allocation. */
            pages[index].baseline = cached ?
                g_image_cache.image + record->guest_address : input + record->content_offset;
            pages[index].file_image = cached;
        }
        const bool writable = (record->permissions & SR_FUNCTION_PAGE_WRITE) != 0U;
        if (writable) pages[index].shadow = malloc(record->size);
        if (pages[index].baseline == NULL || (writable && pages[index].shadow == NULL)) {
            release_pages(pages, header->page_count);
            return false;
        }
        if (generated) {
            if (record->guest_address >= header->stack_low && end <= header->stack_high) {
                stack_generated += record->size;
            } else if (record->guest_address >= header->heap_low && end <= header->heap_high) {
                heap_generated += record->size;
            } else {
                release_pages(pages, header->page_count);
                return false;
            }
        }
    }
    if (stack_generated != header->stack_high - header->stack_low ||
        heap_generated != header->heap_high - header->heap_low) {
        release_pages(pages, header->page_count);
        return false;
    }
    /* Validate every descriptor first, then map adjacent non-guard records
       together. Descriptor boundaries (including generator seed boundaries)
       are unchanged; inaccessible gaps/guards are never bridged. */
    for (size_t first = 0U; first < header->page_count;) {
        if (pages[first].guard) { ++first; continue; }
        size_t last = first + 1U;
        uintptr_t end = (uintptr_t)pages[first].address + records[first].size;
        while (last < header->page_count && !pages[last].guard &&
               pages[last].file_image == pages[first].file_image &&
               (uintptr_t)pages[last].address == end) {
            end += records[last].size;
            ++last;
        }
        void* address = pages[first].address;
        const bool file_image = pages[first].file_image;
        void* mapped = mmap(address, end - (uintptr_t)address, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_FIXED | (file_image ? 0 : MAP_ANONYMOUS),
            file_image ? g_image_cache.fd : -1,
            file_image ? records[first].guest_address : 0);
        if (mapped == MAP_FAILED && file_image) {
            /* Some hosts restrict file-backed mappings. Keep the exact cached
               baseline but restore it through the ordinary anonymous path. */
            mapped = mmap(address, end - (uintptr_t)address, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
            for (size_t i = first; i < last; ++i) pages[i].file_image = false;
        }
        if (mapped != address) {
            release_pages(pages, header->page_count);
            return false;
        }
        first = last;
    }
    *output = pages;
    return true;
}

static bool prepare_source_image(
    const struct sr_function_input_header_v1* header,
    const struct sr_function_intercept_v1* intercepts,
    struct mapped_page_v1* pages, const uint32_t* page_index) {
    /* Match function_oracle.cpp::prepare_intercepts before any guest data
       access. ARM32 executes in this patched image, so its trap bytes are
       observable by ordinary loads too. Translated entry traps live elsewhere.
       Copy only touched immutable baselines; input/cache bytes stay unchanged.
       Patches are applied in source table order, including overlapping ISAs. */
    for (uint32_t index = 0U; index < header->intercept_count; ++index) {
        const struct sr_function_intercept_v1* item = &intercepts[index];
        const uint32_t address = item->guest_address & ~UINT32_C(1);
        const uint32_t size = item->kind == SR_FUNCTION_INTERCEPT_SENTINEL ||
            item->isa == 1U ? 4U : 2U;
        const uint32_t slot = page_index[address >> 12U];
        if (slot == 0U) return false;
        struct mapped_page_v1* page = &pages[slot - 1U];
        if (page->guard || page->generated ||
            (page->record->permissions & SR_FUNCTION_PAGE_EXECUTE) == 0U ||
            address < page->record->guest_address ||
            (uint64_t)address + size >
                (uint64_t)page->record->guest_address + page->record->size) return false;
        if (page->intercepted_baseline == NULL) {
            page->intercepted_baseline = malloc(page->record->size);
            if (page->intercepted_baseline == NULL) return false;
            memcpy(page->intercepted_baseline, page->baseline, page->record->size);
            page->baseline = page->intercepted_baseline;
        }
        uint8_t* site = page->intercepted_baseline + address - page->record->guest_address;
        uint32_t trap = item->isa == 1U ? UINT32_C(0xe7f000f0) : UINT32_C(0xde00);
        if (item->kind == SR_FUNCTION_INTERCEPT_SENTINEL) {
            trap = UINT32_C(0xe7f0def0);
        } else if (item->kind == SR_FUNCTION_INTERCEPT_SVC) {
            uint32_t original = 0U, condition = 0U;
            memcpy(&original, site, size);
            if (item->target != address ||
                !sr_function_svc_trap_v1(original, item->isa, &trap, &condition)) return false;
        }
        memcpy(site, &trap, size);
    }
    return true;
}

static bool protect_page_runs(struct target_run_v1* run, bool restoring) {
    for (size_t first = 0U; first < run->page_count;) {
        if (run->pages[first].guard) { ++first; continue; }
        const int protection = restoring ? PROT_READ | PROT_WRITE :
            tracked_page_protection(run->pages[first].record->permissions);
        uintptr_t end = (uintptr_t)run->pages[first].address +
            run->pages[first].record->size;
        size_t last = first + 1U;
        while (last < run->page_count && !run->pages[last].guard &&
               (uintptr_t)run->pages[last].address == end &&
               (restoring || tracked_page_protection(
                   run->pages[last].record->permissions) == protection)) {
            end += run->pages[last].record->size;
            ++last;
        }
        if (mprotect(run->pages[first].address,
                     end - (uintptr_t)run->pages[first].address, protection) != 0) {
            return false;
        }
        first = last;
    }
    return true;
}

static bool restore_vector_pages(struct target_run_v1* run, uint32_t initial_sp) {
    /* Newly mapped runs already have restoration permissions. Later vectors
       still reset every page, but protection syscalls scale with runs. */
    if (run->vector_index != run->header->first_vector_index &&
        !protect_page_runs(run, true)) return false;
    run->dirty_count = 0U;
    for (size_t index = 0; index < run->page_count; ++index) {
        struct mapped_page_v1* page = &run->pages[index];
        if (page->guard) continue;
        if (page->generated && sr_fill_function_memory_profile_v1(
                run->header->flags, run->header->vector_seed, run->vector_index,
                page->record->guest_address, page->generated_baseline,
                page->record->size, run->header->heap_low,
                run->header->heap_high) != 0) return false;
        if (page->generated && sr_bound_function_stack_arguments_v1(
                run->header->flags,run->vector_index,initial_sp,page->record->guest_address,
                page->generated_baseline,page->record->size) != 0) return false;
        /* Private file mappings already contain the exact patched baseline.
           Read-only guest pages cannot acquire dirt between vectors. */
        if (!page->file_image || (page->shadow != NULL &&
                run->vector_index != run->header->first_vector_index))
            memcpy(page->address, page->baseline, page->record->size);
        if (page->shadow != NULL) memcpy(page->shadow, page->baseline, page->record->size);
        page->dirty = false;
    }
    return protect_page_runs(run, false);
}

static bool append_return_event(struct target_run_v1* run, uint32_t event_target) {
    if (run->event_count - run->vector_event_base >= run->header->max_events_per_vector ||
        run->event_count == run->event_capacity) {
        run->failure_status =
            run->event_count - run->vector_event_base >= run->header->max_events_per_vector
            ? SR_FUNCTION_EVENT_LIMIT : SR_FUNCTION_OUTPUT_LIMIT;
        return false;
    }
    struct sr_function_event_v1* event = &run->events[run->event_count];
    memset(event, 0, sizeof(*event));
    event->vector_index = run->vector_index;
    event->event_index = (uint32_t)(run->event_count - run->vector_event_base);
    event->kind = SR_FUNCTION_EVENT_RETURN;
    event->target = event_target;
    memcpy(event->arguments, run->result->final_observation.core,
           sizeof(event->arguments));
    event->sp = run->result->final_observation.core[13];
    event->nzcv = run->result->final_observation.nzcv;
    if (coverage_stack_budget(run, event->sp)) return false;
    if (!read_guest_bytes(run, event->sp, event->stack, sizeof(event->stack))) {
        internal_failure(run, 7U, event->sp, run->header->return_sentinel);
        return false;
    }
    event->memory_change_offset = (uint32_t)run->change_count;
    if (!capture_changes(run)) {
        run->failure_status = SR_FUNCTION_OUTPUT_LIMIT;
        return false;
    }
    event->memory_change_count =
        (uint32_t)run->change_count - event->memory_change_offset;
    ++run->event_count;
    run->result->final_memory_change_offset = event->memory_change_offset;
    run->result->final_observation.memory_change_offset = event->memory_change_offset;
    run->result->final_observation.memory_change_count = event->memory_change_count;
    run->result->final_observation.outcome = SR_EXEC_OUTCOME_RETURN;
    run->result->final_observation.signal_number = 0U;
    run->result->final_observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    /* The ARM32 oracle returns through the configured sentinel and reports
       that architectural PC in both r15 and guest_pc.  The AArch64 wrapper
       returns to its native caller instead, so normalize the observation to
       the same guest-visible return point before publishing it. */
    const uint32_t return_pc = run->header->return_sentinel & ~UINT32_C(1);
    run->result->final_observation.core[15] = return_pc;
    run->result->final_observation.guest_pc = return_pc;
    return true;
}

static bool validate_intercepts(
    const struct sr_function_input_header_v1* header,
    const struct sr_function_intercept_v1* source,
    const struct sr_function_target_intercept_v1* target,
    size_t target_count) {
    const struct target_run_v1 declarations = {
        .header = header, .source_intercepts = source,
        .native_entries = g_native_entries, .native_entry_count = g_native_entry_count,
    };
    uintptr_t previous_host = 0U;
    uintptr_t previous_return = 0U;
    const uint32_t brk = UINT32_C(0xd4200000) |
        (SR_FUNCTION_TARGET_BRK_IMMEDIATE << 5U);
    for (size_t index = 0; index < target_count; ++index) {
        const struct sr_function_target_intercept_v1* item = &target[index];
        uint32_t instruction = 0U;
        if (item->host_address == 0U || (item->host_address & 3U) != 0U ||
            (index != 0U && (item->host_address < previous_host ||
                (item->host_address == previous_host &&
                 item->caller_return_address <= previous_return))) ||
            ((item->flags & SR_FUNCTION_TARGET_IMPORT_VENEER_R12) == 0U && item->reserved != 0U) ||
            (item->flags & ~(SR_FUNCTION_TARGET_FROM_W16 | SR_FUNCTION_TARGET_IMPORT_VENEER_R12 |
                            SR_FUNCTION_TARGET_CONTINUATION_FRAME | SR_FUNCTION_TARGET_NATIVE_THUNK)) != 0U ||
            ((item->flags & SR_FUNCTION_TARGET_NATIVE_THUNK) != 0U &&
             ((item->flags & (SR_FUNCTION_TARGET_FROM_W16 | SR_FUNCTION_TARGET_CONTINUATION_FRAME)) != 0U ||
              item->kind != SR_FUNCTION_INTERCEPT_FUNCTION || item->caller_return_address != 0U ||
              item->resume_address != 0U ||
              (item->guest_address & ~UINT32_C(1)) != (item->target & ~UINT32_C(1)))) ||
            ((item->flags & SR_FUNCTION_TARGET_CONTINUATION_FRAME) != 0U &&
             ((item->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U ||
              item->caller_return_address != 0U ||
              (item->kind != SR_FUNCTION_INTERCEPT_FUNCTION &&
               item->kind != SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN))) ||
            ((item->flags & SR_FUNCTION_TARGET_IMPORT_VENEER_R12) != 0U &&
             ((item->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U ||
              (item->kind != SR_FUNCTION_INTERCEPT_IMPORT && item->kind != SR_FUNCTION_INTERCEPT_IMPORT_NORETURN &&
               item->kind != SR_FUNCTION_INTERCEPT_FUNCTION && item->kind != SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN))) ||
            item->kind < SR_FUNCTION_INTERCEPT_FUNCTION ||
            (item->kind > SR_FUNCTION_INTERCEPT_SVC &&
             item->kind != SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN &&
             item->kind != SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) ||
            ((item->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U &&
                item->kind != SR_FUNCTION_INTERCEPT_FUNCTION) ||
            (item->kind == SR_FUNCTION_INTERCEPT_SVC &&
                item->caller_return_address == 0U) ||
            (item->kind != SR_FUNCTION_INTERCEPT_SVC &&
                item->caller_return_address != 0U)) return false;
        memcpy(&instruction, (const void*)item->host_address, sizeof(instruction));
        if (instruction != brk) return false;
        previous_host = item->host_address;
        previous_return = item->caller_return_address;
        if ((item->flags & SR_FUNCTION_TARGET_FROM_W16) != 0U) continue;
        if ((item->flags & SR_FUNCTION_TARGET_NATIVE_THUNK) != 0U) {
            /* Composition executes real code, never an abstract substitute. */
            if (native_destination(&declarations, item->target) == 0U ||
                    resolve_dynamic_boundary(&declarations, item->target) != NULL) return false;
            continue;
        }
        bool found = false;
        for (uint32_t source_index = 0U; source_index < header->intercept_count;
             ++source_index) {
            const struct sr_function_intercept_v1* candidate = &source[source_index];
            if (candidate->kind == item->kind && candidate->target == item->target &&
                ((item->kind != SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN &&
                  item->kind != SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) ||
                 (candidate->guest_address & ~UINT32_C(1)) ==
                 (item->guest_address & ~UINT32_C(1))) &&
                (item->kind != SR_FUNCTION_INTERCEPT_SVC ||
                    (candidate->guest_address & ~UINT32_C(1)) ==
                    (item->guest_address & ~UINT32_C(1)))) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

/* Entry argument adapter: a header entry at this page names original A32
   code `mov r0, r1; ldr pc, [pc, #-4]; .word entry` that the source executes
   before the function. The target starts at the translated function, so it
   applies the identical r0 <- r1 copy to the generated state. Any other
   content at this entry is rejected; batches entering elsewhere are unchanged. */
#define SR_FUNCTION_ENTRY_ADAPTER_ADDRESS UINT32_C(0x2bffe000)

uint32_t sr_function_target_entry_adapter_version_v1(void) { return 1U; }

static int entry_adapter(const uint8_t* input, size_t input_size,
                         const struct sr_function_input_header_v1* header) {
    if (header->function_entry != SR_FUNCTION_ENTRY_ADAPTER_ADDRESS) return 0;
    const struct sr_function_page_v1* records =
        (const struct sr_function_page_v1*)(input + header->pages_offset);
    for (uint32_t index = 0U; index < header->page_count; ++index) {
        const struct sr_function_page_v1* record = &records[index];
        if (record->guest_address != SR_FUNCTION_ENTRY_ADAPTER_ADDRESS) continue;
        uint32_t words[3];
        if (record->permissions != (SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE) ||
            record->size < sizeof(words) ||
            record->content_offset == SR_FUNCTION_GENERATED_CONTENT ||
            record->content_offset == SR_FUNCTION_GUARD_CONTENT ||
            !range_fits(input_size, record->content_offset, sizeof(words), 1U)) return -1;
        memcpy(words, input + record->content_offset, sizeof(words));
        const uint32_t target = words[2] & ~UINT32_C(1);
        return words[0] == UINT32_C(0xe1a00001) && words[1] == UINT32_C(0xe51ff004) &&
            target >= header->function_low && target < header->function_high &&
            (target >> 12U) != (SR_FUNCTION_ENTRY_ADAPTER_ADDRESS >> 12U) ? 1 : -1;
    }
    return -1;
}

static bool validate_input(const uint8_t* input, size_t input_size,
                           const struct sr_function_input_header_v1** header_out,
                           const struct sr_function_intercept_v1** intercepts_out,
                           const uint32_t** returns_out) {
    if (input == NULL || input_size < sizeof(struct sr_function_input_header_v1)) return false;
    const struct sr_function_input_header_v1* header =
        (const struct sr_function_input_header_v1*)input;
    const uint64_t intercept_offset = sizeof(*header) +
        (uint64_t)header->page_count * sizeof(struct sr_function_page_v1);
    const uint64_t returns_offset = intercept_offset +
        (uint64_t)header->intercept_count * sizeof(struct sr_function_intercept_v1);
    const uint64_t data_offset = returns_offset +
        (uint64_t)header->call_return_count * sizeof(uint32_t);
    if (header->magic != SR_FUNCTION_INPUT_MAGIC ||
        header->abi_version != SR_FUNCTION_ABI_VERSION ||
        header->header_size != sizeof(*header) || header->total_size != input_size ||
        input_size > SR_FUNCTION_TARGET_MAX_INPUT_BYTES ||
        (header->flags != 0U && header->flags != SR_FUNCTION_INPUT_BOUNDED_OBJECT &&
         header->flags != SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS) ||
        header->vector_generator_version != SR_FUNCTION_VECTOR_GENERATOR_VERSION ||
        header->execution_semantics_version != SR_FUNCTION_EXECUTION_SEMANTICS_VERSION ||
        header->function_id == 0U || header->function_low >= header->function_high ||
        (header->function_entry & ~UINT32_C(1)) < header->function_low ||
        (header->function_entry & ~UINT32_C(1)) >= header->function_high ||
        header->vector_count == 0U ||
        header->vector_count > SR_FUNCTION_TARGET_MAX_VECTORS ||
        header->page_count == 0U || header->page_count > SR_FUNCTION_TARGET_MAX_PAGES ||
        header->intercept_count == 0U ||
        header->intercept_count > SR_FUNCTION_TARGET_MAX_INTERCEPTS ||
        header->max_events_per_vector == 0U ||
        header->max_events_per_vector > SR_FUNCTION_TARGET_MAX_EVENTS_PER_VECTOR ||
        header->max_output_bytes < sizeof(struct sr_function_output_header_v1) ||
        header->max_output_bytes > SR_FUNCTION_TARGET_MAX_OUTPUT_BYTES ||
        header->first_vector_index > UINT64_MAX - (header->vector_count - 1U) ||
        header->pages_offset != sizeof(*header) ||
        header->intercepts_offset != intercept_offset ||
        header->call_returns_offset != returns_offset ||
        header->data_offset != data_offset || data_offset > input_size ||
        !range_fits(input_size, header->pages_offset, header->page_count,
                    sizeof(struct sr_function_page_v1)) ||
        !range_fits(input_size, header->intercepts_offset, header->intercept_count,
                    sizeof(struct sr_function_intercept_v1)) ||
        !range_fits(input_size, header->call_returns_offset, header->call_return_count,
                    sizeof(uint32_t)) || header->entry_nzcv_xor != 0U ||
        header->entry_fpscr_xor != 0U) return false;
    const struct sr_function_intercept_v1* intercepts =
        (const struct sr_function_intercept_v1*)(input + header->intercepts_offset);
    const uint32_t* returns = (const uint32_t*)(input + header->call_returns_offset);
    uint64_t previous_key = 0U;
    uint32_t sentinel_count = 0U;
    for (uint32_t index = 0U; index < header->intercept_count; ++index) {
        const struct sr_function_intercept_v1* item = &intercepts[index];
        const uint32_t address = item->guest_address & ~UINT32_C(1);
        const uint64_t key = (uint64_t)address << 32U | item->isa;
        if (item->isa < 1U || item->isa > 2U ||
            item->kind < SR_FUNCTION_INTERCEPT_FUNCTION || item->kind > SR_FUNCTION_INTERCEPT_IMPORT_NORETURN ||
            (item->isa == 1U && (address & 3U) != 0U) ||
            (index != 0U && key <= previous_key)) return false;
        previous_key = key;
        if (item->kind == SR_FUNCTION_INTERCEPT_SENTINEL) {
            if (address != (header->return_sentinel & ~UINT32_C(1)) || (address & 3U) != 0U) return false;
            ++sentinel_count;
        }
    }
    if (sentinel_count != 1U) return false;
    for (uint32_t index = 1U; index < header->call_return_count; ++index) {
        if (returns[index - 1U] >= returns[index]) return false;
    }
    *header_out = header;
    *intercepts_out = intercepts;
    *returns_out = returns;
    return true;
}

/* Bound an event-limit output: completed vectors whole, then the longest
   prefix of the cut-off vector's events (with their memory changes) that
   fits. False when even the completed vectors do not fit. */
static bool cutoff_prefix_extent(const struct target_run_v1* run, uint32_t vector_runs,
                                 uint64_t limit, size_t* event_count, size_t* change_count) {
    const size_t first = run->vector_event_base;
    size_t changes = first < run->event_count
        ? run->events[first].memory_change_offset : run->change_count;
    uint64_t size = sizeof(struct sr_function_output_header_v1) +
        (uint64_t)vector_runs * sizeof(struct sr_function_result_v1) +
        (uint64_t)first * sizeof(struct sr_function_event_v1) +
        (uint64_t)changes * sizeof(struct sr_exec_memory_change_v1);
    if (size > limit) return false;
    size_t events = first;
    while (events < run->event_count) {
        const struct sr_function_event_v1* event = &run->events[events];
        const size_t end = (size_t)event->memory_change_offset + event->memory_change_count;
        const uint64_t next = size + sizeof(struct sr_function_event_v1) +
            (uint64_t)(end - changes) * sizeof(struct sr_exec_memory_change_v1);
        if (next > limit) break;
        size = next;
        changes = end;
        ++events;
    }
    *event_count = events;
    *change_count = changes;
    return true;
}

static int emit_failure(uint32_t status, uint64_t vector_index,
                        const struct timespec* started, uint8_t* output,
                        size_t capacity, size_t* output_size) {
    if (capacity < sizeof(struct sr_function_output_header_v1)) return ENOSPC;
    struct timespec ended;
    clock_gettime(CLOCK_MONOTONIC, &ended);
    struct sr_function_output_header_v1 header;
    memset(&header, 0, sizeof(header));
    header.magic = SR_FUNCTION_OUTPUT_MAGIC;
    header.abi_version = SR_FUNCTION_ABI_VERSION;
    header.header_size = sizeof(header);
    header.total_size = sizeof(header);
    header.status = status;
    header.results_offset = sizeof(header);
    header.events_offset = sizeof(header);
    header.memory_changes_offset = sizeof(header);
    header.failure_vector_index_low = (uint32_t)vector_index;
    header.failure_vector_index_high = (uint32_t)(vector_index >> 32U);
    header.elapsed_nanoseconds = elapsed_nanoseconds(started, &ended);
    memcpy(output, &header, sizeof(header));
    *output_size = sizeof(header);
    return 0;
}

int sr_function_target_batch_v1(
    const uint8_t* input, size_t input_size, const void* function_entry,
    const struct sr_function_target_intercept_v1* intercepts,
    size_t intercept_count, uint8_t* output, size_t output_capacity,
    size_t* output_size) {
    struct timespec started;
    clock_gettime(CLOCK_MONOTONIC, &started);
    if (output == NULL || output_size == NULL ||
        output_capacity < sizeof(struct sr_function_output_header_v1)) return EINVAL;
    *output_size = 0U;
    if (atomic_flag_test_and_set(&g_in_use)) {
        return emit_failure(SR_FUNCTION_INTERNAL_ERROR, 0U, &started,
                            output, output_capacity, output_size);
    }
    memset(g_failure_context, 0, sizeof(g_failure_context));
    memset(g_fp_failure_context, 0, sizeof(g_fp_failure_context));
    g_event_trace_count = 0U;
    int result_code = 0;
    const struct sr_function_input_header_v1* header = NULL;
    const struct sr_function_intercept_v1* source_intercepts = NULL;
    const uint32_t* call_returns = NULL;
    if (function_entry == NULL || intercept_count > SR_FUNCTION_TARGET_MAX_INTERCEPTS ||
        (intercept_count != 0U && intercepts == NULL) ||
        !validate_input(input, input_size, &header, &source_intercepts, &call_returns) ||
        header->max_output_bytes > output_capacity ||
        !validate_intercepts(header, source_intercepts, intercepts, intercept_count) ||
        entry_adapter(input, input_size, header) < 0) {
        result_code = emit_failure(SR_FUNCTION_INPUT_INVALID, 0U, &started,
                                   output, output_capacity, output_size);
        goto done;
    }
    const bool copy_entry_r1 = entry_adapter(input, input_size, header) == 1;
    void* reservation = mmap(NULL, SR_EXEC_WINDOW_BYTES, PROT_NONE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (reservation == MAP_FAILED) {
        result_code = emit_failure(SR_FUNCTION_MAPPING_FAILED, 0U, &started,
                                   output, output_capacity, output_size);
        goto done;
    }
    struct mapped_page_v1* pages = NULL;
    const bool cached_image = image_cache_matches(input, input_size, header);
    if (!map_pages(input, input_size, header, (uintptr_t)reservation, cached_image, &pages)) {
        munmap(reservation, SR_EXEC_WINDOW_BYTES);
        result_code = emit_failure(SR_FUNCTION_MAPPING_FAILED, 0U, &started,
                                   output, output_capacity, output_size);
        goto done;
    }
    const size_t result_capacity = header->vector_count;
    const size_t result_bytes = result_capacity * sizeof(struct sr_function_result_v1);
    const size_t remaining = header->max_output_bytes > sizeof(struct sr_function_output_header_v1) +
        result_bytes ? header->max_output_bytes - sizeof(struct sr_function_output_header_v1) -
        result_bytes : 0U;
    size_t event_capacity = remaining / sizeof(struct sr_function_event_v1);
    const uint64_t requested_events =
        (uint64_t)header->vector_count * header->max_events_per_vector;
    if (event_capacity > requested_events) event_capacity = (size_t)requested_events;
    const size_t change_capacity = remaining / sizeof(struct sr_exec_memory_change_v1);
    uint32_t* page_index = calloc(UINT32_C(0x100000), sizeof(*page_index));
    uint32_t* dirty_pages = malloc(header->page_count * sizeof(*dirty_pages));
    struct sr_function_result_v1* results = calloc(result_capacity, sizeof(*results));
    struct sr_function_event_v1* events = calloc(
        event_capacity == 0U ? 1U : event_capacity, sizeof(*events));
    struct sr_exec_memory_change_v1* changes = calloc(
        change_capacity == 0U ? 1U : change_capacity, sizeof(*changes));
    if (results == NULL || events == NULL || changes == NULL || page_index == NULL ||
        dirty_pages == NULL || event_capacity == 0U) {
        free(page_index); free(dirty_pages);
        free(results); free(events); free(changes);
        release_pages(pages, header->page_count);
        munmap(reservation, SR_EXEC_WINDOW_BYTES);
        result_code = emit_failure(SR_FUNCTION_OUTPUT_LIMIT, 0U, &started,
                                   output, output_capacity, output_size);
        goto done;
    }
    for (uint32_t index = 0U; index < header->page_count; ++index) {
        if (pages[index].guard) continue;
        const uint64_t end = (uint64_t)pages[index].record->guest_address + pages[index].record->size;
        for (uint64_t address = pages[index].record->guest_address; address < end; address += 4096U)
            page_index[address >> 12U] = index + 1U;
    }
    struct sigaction previous[6];
    struct itimerval existing_timer = {0};
    const bool timer_available = g_coverage_cpu_budget_us == 0U ||
        (getitimer(ITIMER_VIRTUAL, &existing_timer) == 0 &&
         existing_timer.it_value.tv_sec == 0 && existing_timer.it_value.tv_usec == 0 &&
         existing_timer.it_interval.tv_sec == 0 && existing_timer.it_interval.tv_usec == 0);
    const bool source_image_ready = cached_image ||
        prepare_source_image(header, source_intercepts, pages, page_index);
    if (source_image_ready && !cached_image)
        retain_image_cache(input, input_size, header, pages);
    if (!source_image_ready || !timer_available || !install_handlers(previous)) {
        free(page_index); free(dirty_pages);
        free(results); free(events); free(changes);
        release_pages(pages, header->page_count);
        munmap(reservation, SR_EXEC_WINDOW_BYTES);
        result_code = emit_failure(source_image_ready ? SR_FUNCTION_SIGNAL_SETUP_FAILED :
                                   SR_FUNCTION_INPUT_INVALID, 0U, &started,
                                   output, output_capacity, output_size);
        goto done;
    }
    struct target_run_v1 run;
    memset(&run, 0, sizeof(run));
    run.header = header;
    run.source_intercepts = source_intercepts;
    run.call_returns = call_returns;
    run.intercepts = intercepts;
    run.intercept_count = intercept_count;
    run.pages = pages;
    run.page_count = header->page_count;
    run.page_index = page_index;
    run.dirty_pages = dirty_pages;
    run.window = (uintptr_t)reservation;
    run.events = events;
    run.event_capacity = event_capacity;
    run.changes = changes;
    run.change_capacity = change_capacity;
    run.pc_map = g_pc_map;
    run.pc_map_count = g_pc_map_count;
    run.native_entries = g_native_entries;
    run.native_entry_count = g_native_entry_count;
    uint32_t failure_status = SR_FUNCTION_OK;
    uint64_t failure_vector = 0U;
    uint32_t vector_runs = 0U;
    for (uint32_t offset = 0U; offset < header->vector_count; ++offset) {
        run.vector_index = header->first_vector_index + offset;
        run.vector_event_base = (uint32_t)run.event_count;
        run.result = &results[offset];
        run.result->vector_index = run.vector_index;
        run.result->event_offset = run.vector_event_base;
        run.failure_status = SR_FUNCTION_OK;
        run.finished = false;
        struct sr_exec_state_v1 state;
        if (sr_generate_function_vector_profile_v1(
                header->flags, header->function_entry, header->vector_seed, run.vector_index,
                header->stack_low, header->stack_high, header->heap_low,
                header->heap_high, header->return_sentinel, &state) != 0) {
            failure_status = SR_FUNCTION_INTERNAL_ERROR;
            failure_vector = run.vector_index;
            break;
        }
        if (copy_entry_r1) state.core[0] = state.core[1];
        struct sr_exec_context_v1 native_context;
        if (!restore_vector_pages(&run,state.core[13])) {
            failure_status = SR_FUNCTION_MAPPING_FAILED;
            failure_vector = run.vector_index;
            break;
        }
        memset(&native_context, 0, sizeof(native_context));
        native_context.fpscr_image = state.fpscr;
        native_context.q_flag = state.q_flag;
        native_context.ge_bits = state.ge_bits;
        native_context.tpidruro = state.tpidruro;
        native_context.exclusive_address = state.exclusive_address;
        native_context.exclusive_value = state.exclusive_value;
        native_context.errno_slot_address = state.errno_slot_address;
        native_context.shadow_stack_pointer = state.shadow_stack_pointer;
        native_context.exclusive_width = state.exclusive_width;
        native_context.exclusive_valid = state.exclusive_valid;
        run.native_context = &native_context;
        memset(&run.result->final_observation, 0,
               sizeof(run.result->final_observation));
        run.result->final_observation.fault_guest_address =
            SR_EXEC_INVALID_GUEST_ADDRESS;
        /* A terminal/fault/limit siglongjmp bypasses sr_exec_invoke_v1's
           assembly epilogue. POSIX jump buffers do not restore FPCR/FPSR.
           Preserve the caller's complete FP environment on every vector,
           after capturing guest state but before host arithmetic/serialization. */
        uint64_t host_fpcr, host_fpsr;
        __asm__ volatile("mrs %0, fpcr\n\tmrs %1, fpsr"
                         : "=r"(host_fpcr), "=r"(host_fpsr));
        /* The generated guest view enters as the library's host image. */
        sr_vfp_host_image(state.vectors, g_vfp_layout);
        g_run = &run;
        if (sigsetjmp(run.recovery, 1) == 0) {
            if (g_coverage_cpu_budget_us != 0U &&
                !set_coverage_timer(g_coverage_cpu_budget_us)) {
                run.failure_status = SR_FUNCTION_SIGNAL_SETUP_FAILED;
            } else {
                sr_exec_invoke_v1((const uint8_t*)function_entry, &state,
                                  run.window, &native_context,
                                  &run.result->final_observation);
                /* A native return stores the host image; signal paths
                   already publish the guest view (state_from_context). */
                sr_vfp_guest_view(run.result->final_observation.vectors, g_vfp_layout);
            }
        }
        if (g_coverage_cpu_budget_us != 0U && !set_coverage_timer(0U))
            run.failure_status = SR_FUNCTION_SIGNAL_SETUP_FAILED;
        __asm__ volatile("msr fpcr, %0\n\tmsr fpsr, %1"
                         : : "r"(host_fpcr), "r"(host_fpsr) : "memory");
        g_run = NULL;
        if (run.failure_status != SR_FUNCTION_OK) {
            failure_status = run.failure_status;
            failure_vector = run.vector_index;
            break;
        }
        if (!run.finished && !append_return_event(&run, header->return_sentinel)) {
            failure_status = run.failure_status;
            failure_vector = run.vector_index;
            break;
        }
        run.result->event_count = (uint32_t)run.event_count - run.vector_event_base;
        ++vector_runs;
        const uint64_t used = sizeof(struct sr_function_output_header_v1) +
            (uint64_t)vector_runs * sizeof(struct sr_function_result_v1) +
            (uint64_t)run.event_count * sizeof(struct sr_function_event_v1) +
            (uint64_t)run.change_count * sizeof(struct sr_exec_memory_change_v1);
        if (used > header->max_output_bytes) {
            failure_status = SR_FUNCTION_OUTPUT_LIMIT;
            failure_vector = run.vector_index;
            break;
        }
    }
    restore_handlers(previous);
    size_t event_count = run.event_count;
    size_t change_count = run.change_count;
    /* An event-limit cutoff still publishes the completed vectors plus the
       cut-off vector's recorded event prefix, trimmed to the output limit, so
       both sides can be compared up to the shorter cutoff. */
    bool publish = failure_status == SR_FUNCTION_OK;
    if (failure_status == SR_FUNCTION_EVENT_LIMIT) {
        publish = cutoff_prefix_extent(&run, vector_runs,
            header->max_output_bytes < output_capacity ? header->max_output_bytes : output_capacity,
            &event_count, &change_count);
    }
    if (!publish) {
        result_code = emit_failure(failure_status, failure_vector, &started,
                                   output, output_capacity, output_size);
    } else {
        struct timespec ended;
        clock_gettime(CLOCK_MONOTONIC, &ended);
        struct sr_function_output_header_v1 output_header;
        memset(&output_header, 0, sizeof(output_header));
        output_header.magic = SR_FUNCTION_OUTPUT_MAGIC;
        output_header.abi_version = SR_FUNCTION_ABI_VERSION;
        output_header.header_size = sizeof(output_header);
        output_header.status = failure_status;
        output_header.result_count = vector_runs;
        output_header.event_count = (uint32_t)event_count;
        output_header.memory_change_count = (uint32_t)change_count;
        output_header.vector_runs = vector_runs;
        output_header.results_offset = sizeof(output_header);
        output_header.events_offset = output_header.results_offset +
            vector_runs * sizeof(struct sr_function_result_v1);
        output_header.memory_changes_offset = output_header.events_offset +
            (uint32_t)event_count * sizeof(struct sr_function_event_v1);
        output_header.total_size = output_header.memory_changes_offset +
            (uint32_t)change_count * sizeof(struct sr_exec_memory_change_v1);
        if (failure_status != SR_FUNCTION_OK) {
            output_header.failure_vector_index_low = (uint32_t)failure_vector;
            output_header.failure_vector_index_high = (uint32_t)(failure_vector >> 32U);
        }
        output_header.elapsed_nanoseconds = elapsed_nanoseconds(&started, &ended);
        uint8_t* cursor = output;
        memcpy(cursor, &output_header, sizeof(output_header));
        cursor += sizeof(output_header);
        memcpy(cursor, results, vector_runs * sizeof(*results));
        cursor += vector_runs * sizeof(*results);
        memcpy(cursor, events, event_count * sizeof(*events));
        cursor += event_count * sizeof(*events);
        memcpy(cursor, changes, change_count * sizeof(*changes));
        cursor += change_count * sizeof(*changes);
        *output_size = (size_t)(cursor - output);
    }
    free(page_index); free(dirty_pages);
    free(results); free(events); free(changes);
    release_pages(pages, header->page_count);
    munmap(reservation, SR_EXEC_WINDOW_BYTES);
done:
    atomic_flag_clear(&g_in_use);
    return result_code;
}
