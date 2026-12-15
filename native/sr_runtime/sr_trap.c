/* SR-C3 signal classification and async-signal-safe fatal reports. */

#include "sr_runtime_internal.h"

#include <errno.h>
#include <link.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>
#if defined(__ANDROID__)
#include <android/set_abort_message.h>
#endif
#include "sr_fp_status.h"
#include <unistd.h>

#define SR_FPSIMD_MAGIC UINT32_C(0x46508001)
#define SR_SIGNAL_COUNT 5
#define SR_BACKTRACE_LIMIT 32
#define SR_HOST_STACK_LIMIT (8U * 1024U * 1024U)

static const int sr_signals[SR_SIGNAL_COUNT] = {SIGTRAP, SIGSEGV, SIGBUS, SIGILL, SIGFPE};
static struct sigaction sr_previous[SR_SIGNAL_COUNT];
/* SIGABRT as the process had it before guest code ran (Android: its crash
 * handler, which writes the tombstone). Zero, i.e. SIG_DFL, until install. */
static struct sigaction sr_abort_previous;
static atomic_bool sr_handlers_installed;
static atomic_flag sr_reporting = ATOMIC_FLAG_INIT;

#define SR_NATIVE_EXECUTABLE_RANGES 8
struct sr_native_image {
    const struct sr_runtime_tables *tables;
    uintptr_t low[SR_NATIVE_EXECUTABLE_RANGES], high[SR_NATIVE_EXECUTABLE_RANGES];
    uint32_t count, matches;
    int error;
};
static struct sr_native_image sr_native_images[SR_RUNTIME_MAX_LIBRARIES];
static atomic_uint sr_native_image_count;

static int sr_index_native_image(struct dl_phdr_info *info, size_t size, void *opaque) {
    (void)size;
    struct sr_native_image *image = opaque;
    const uintptr_t anchor = (uintptr_t)image->tables->host_anchor;
    bool owns_anchor = false;
    for (uint32_t index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr) *header = &info->dlpi_phdr[index];
        if (header->p_type != PT_LOAD) continue;
        if (header->p_vaddr > UINTPTR_MAX - info->dlpi_addr) continue;
        const uintptr_t low = info->dlpi_addr + header->p_vaddr;
        if (header->p_memsz <= UINTPTR_MAX - low && anchor >= low &&
            anchor - low < header->p_memsz) owns_anchor = true;
    }
    if (!owns_anchor) return 0;
    if (++image->matches != 1) { image->error = EINVAL; return 0; }
    for (uint32_t index = 0; index < info->dlpi_phnum; ++index) {
        const ElfW(Phdr) *header = &info->dlpi_phdr[index];
        if (header->p_type != PT_LOAD || !(header->p_flags & PF_X) || !header->p_memsz) continue;
        if (image->count == SR_NATIVE_EXECUTABLE_RANGES ||
            header->p_vaddr > UINTPTR_MAX - info->dlpi_addr) { image->error = EOVERFLOW; break; }
        const uintptr_t low = info->dlpi_addr + header->p_vaddr;
        if (header->p_memsz > UINTPTR_MAX - low) { image->error = EOVERFLOW; break; }
        image->low[image->count] = low;
        image->high[image->count++] = low + header->p_memsz;
    }
    return 0;
}

int sr_trap_register_native_image(const struct sr_runtime_tables *tables) {
    const uint32_t count = atomic_load_explicit(&sr_native_image_count, memory_order_relaxed);
    if (count == SR_RUNTIME_MAX_LIBRARIES) return ENOSPC;
    struct sr_native_image image = {.tables = tables};
    dl_iterate_phdr(sr_index_native_image, &image);
    if (image.error) return image.error;
    if (image.matches != 1 || image.count == 0) return EINVAL;
    sr_native_images[count] = image;
    atomic_store_explicit(&sr_native_image_count, count + 1U, memory_order_release);
    return 0;
}

static const struct sr_runtime_tables *sr_native_tables_for_host(uintptr_t pc) {
    const uint32_t count = atomic_load_explicit(&sr_native_image_count, memory_order_acquire);
    const struct sr_runtime_tables *owner = NULL;
    for (uint32_t index = 0; index < count; ++index) {
        const struct sr_native_image *image = &sr_native_images[index];
        for (uint32_t range = 0; range < image->count; ++range) {
            if (pc < image->low[range] || pc >= image->high[range]) continue;
            if (owner != NULL && owner != image->tables) return NULL;
            owner = image->tables;
            break;
        }
    }
    return owner;
}

struct sr_context_header {
    uint32_t magic;
    uint32_t size;
};

static bool sr_pc_in_generated(uintptr_t pc) {
    return sr_tables_for_host(pc) != NULL;
}

static bool sr_pc_in_entry(uintptr_t pc) {
    return pc >= (uintptr_t)sr_entry_text_begin && pc < (uintptr_t)sr_entry_text_end;
}

static bool sr_decode_brk(uintptr_t pc, bool owns_guest_word,
                          uint32_t *immediate, uint32_t *word) {
    if ((pc & 3U) != 0) return false;
    const uint32_t instruction = *(const volatile uint32_t *)pc;
    if ((instruction & UINT32_C(0xffe0001f)) != UINT32_C(0xd4200000)) return false;
    const uint32_t value = (instruction >> 5) & 0xffffU;
    if (value != SR_MEMORY_ALIGNMENT_BRK && value != SR_GUEST_UNDEFINED_BRK &&
        value != SR_MAPPED_ALIGNMENT_BRK &&
        (value < 1 || value > SR_TRAP_CODE_COUNT)) return false;
    *immediate = value;
    /* A mapped alignment trap has no word after it; it may be the last
       instruction of the generated text. */
    *word = owns_guest_word && value != SR_MAPPED_ALIGNMENT_BRK ?
        *(const volatile uint32_t *)(pc + 4U) : 0;
    return true;
}

static const char *sr_pc_source_name(uint32_t source) {
    switch (source) {
        case SR_PC_HOST_MAP: return "host-map";
        case SR_PC_BRK_WORD: return "brk-word";
        case SR_PC_SPILL_MAP: return "spill-map";
        default: return "unknown";
    }
}

const char *sr_trap_name(uint32_t code) {
    switch (code) {
        case SR_TRAP_UNSUPPORTED_INSTANCE: return "SR_UNSUPPORTED_INSTANCE";
        case SR_TRAP_UNOWNED: return "SR_UNOWNED";
        case SR_TRAP_INDIRECT_MISS: return "SR_INDIRECT_MISS";
        case SR_TRAP_ISA_MISMATCH: return "SR_ISA_MISMATCH";
        case SR_TRAP_RET_MISMATCH: return "SR_RET_MISMATCH";
        case SR_TRAP_JT_RANGE: return "SR_JT_RANGE";
        case SR_TRAP_EH_ACROSS_HOST: return "SR_EH_ACROSS_HOST";
        case SR_TRAP_IMPORT_UNIMPLEMENTED: return "SR_IMPORT_UNIMPLEMENTED";
        case SR_TRAP_HANDLE_INVALID: return "SR_HANDLE_INVALID";
        case SR_TRAP_WINDOW_RANGE: return "SR_WINDOW_RANGE";
        case SR_TRAP_SIGNAL_UNSUPPORTED: return "SR_SIGNAL_UNSUPPORTED";
        case SR_TRAP_SYSCALL_UNSUPPORTED: return "SR_SYSCALL_UNSUPPORTED";
        case SR_FATAL_GUEST_FAULT: return "SR_FATAL_GUEST_FAULT";
        case SR_FATAL_HEAP_CORRUPTION: return "SR_FATAL_HEAP_CORRUPTION";
        case SR_FATAL_RUNTIME: return "SR_FATAL_RUNTIME";
        default: return "SR_UNKNOWN_FATAL";
    }
}

static void sr_line_start(struct sr_text *text, const char *label) {
    sr_text_reset(text);
    sr_text_string(text, "SR-REPORT ");
    sr_text_string(text, label);
}

static void sr_field_decimal(struct sr_text *text, const char *label, uint64_t value) {
    sr_text_string(text, " ");
    sr_text_string(text, label);
    sr_text_string(text, "=");
    sr_text_decimal(text, value);
}

static void sr_field_hex(struct sr_text *text, const char *label, uint64_t value, int digits) {
    sr_text_string(text, " ");
    sr_text_string(text, label);
    sr_text_string(text, "=0x");
    sr_text_hex(text, value, digits);
}

static bool sr_any_scalar_lanes(void) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t table = 0; table < count; ++table) {
        const struct sr_runtime_tables *tables = sr_state.registrations[table];
        for (uint32_t index = 0; index < tables->image_count; ++index)
            if (tables->images[index].vfp_layout != SR_VFP_LAYOUT_PACKED) return true;
    }
    return false;
}

void sr_snapshot_guest_vectors(struct sr_guest_snapshot *snapshot) {
    snapshot->vfp_layout = UINT32_MAX;
    if (!sr_any_scalar_lanes()) {
        snapshot->vfp_layout = SR_VFP_LAYOUT_PACKED;
        return;
    }
    if (!snapshot->guest_pc_known) return;
    const uint32_t guest = snapshot->r[15] & ~1U;
    const struct sr_runtime_tables *tables =
        snapshot->tables != NULL ? snapshot->tables : sr_tables_for_guest(guest);
    if (tables == NULL) return;
    const uint32_t layout = sr_image_vfp_layout(tables, guest);
    if (layout > SR_VFP_LAYOUT_SCALAR_LANES) return;
    sr_vfp_guest_view(snapshot->q, layout);
    snapshot->vfp_layout = layout;
}

static void sr_snapshot_ucontext(struct sr_guest_snapshot *snapshot, ucontext_t *context,
                                 uintptr_t pc) {
    memset(snapshot, 0, sizeof(*snapshot));
    const mcontext_t *machine = &context->uc_mcontext;
    for (uint32_t index = 0; index < 4; ++index) snapshot->r[index] = machine->regs[index];
    for (uint32_t index = 0; index < 8; ++index) snapshot->r[4 + index] = machine->regs[19 + index];
    snapshot->r[12] = machine->regs[9];
    snapshot->r[13] = machine->regs[27];
    snapshot->r[14] = machine->regs[10];
    snapshot->nzcv = (uint32_t)(machine->pstate >> 28) & 0xfU;
    snapshot->host_pc = pc;
    snapshot->host_fp = machine->regs[29];
    snapshot->host_sp = machine->sp;
#ifdef SR_M0_DIAGNOSTIC
    {
        const uintptr_t base = (uintptr_t)sr_state.window;
        const uintptr_t access = machine->regs[12];
        snapshot->reserved = base != 0 && access >= base &&
            access - base < SR_WINDOW_RESERVATION ? (uint32_t)(access - base) : UINT32_MAX;
    }
#endif
    struct sr_host_map_entry mapped;
    if (sr_host_map_lookup(pc, &snapshot->tables, &mapped)) {
        snapshot->r[15] = mapped.guest_pc;
        snapshot->guest_pc_known = 1;
        snapshot->guest_pc_source = SR_PC_HOST_MAP;
    }

    const uint8_t *cursor = machine->__reserved;
    const uint8_t *end = cursor + sizeof(machine->__reserved);
    while ((size_t)(end - cursor) >= sizeof(struct sr_context_header)) {
        const struct sr_context_header *header = (const void *)cursor;
        if (header->magic == 0 && header->size == 0) break;
        if (header->size < sizeof(*header) || header->size > (uint32_t)(end - cursor)) break;
        if (header->magic == SR_FPSIMD_MAGIC && header->size >= 16U + 32U * 16U) {
            memcpy(snapshot->q, cursor + 16U, sizeof(snapshot->q));
            snapshot->vectors_known = 1;
            /* Lane descriptors below name guest homes. */
            sr_snapshot_guest_vectors(snapshot);
            break;
        }
        cursor += header->size;
    }

    const struct sr_thread_context *thread = (const void *)(uintptr_t)machine->regs[15];
    if (sr_thread_context_registered(thread)) {
        snapshot->context = thread;
        snapshot->fpscr = sr_fp_status_signal(thread->fpscr_image, thread->reserved0,
            machine->__reserved, sizeof(machine->__reserved));
        if (snapshot->vfp_layout == UINT32_MAX && (thread->reserved0 &
                (SR_FP_LANES_CACHED | SR_FP_SIMD_PENDING | SR_FP_VECTOR_PENDING)) != 0)
            snapshot->vectors_known = 0;
        if (snapshot->vectors_known && !sr_fp_lanes_materialized(snapshot->q,
                cursor+16U, machine->regs[14], machine->regs[17], thread->reserved0)) {
            snapshot->vectors_known = 0;
        }
        snapshot->q_flag = thread->q_flag;
        snapshot->ge_bits = thread->ge_bits;
    }
}

static void sr_emit_header(uint32_t code, const char *reason, uint32_t detail) {
    struct sr_text text;
    sr_line_start(&text, "fatal");
    sr_field_decimal(&text, "code", code);
    sr_text_string(&text, " name=");
    sr_text_string(&text, sr_trap_name(code));
    sr_text_string(&text, " reason=");
    sr_text_string(&text, reason != NULL ? reason : "unspecified");
    sr_field_hex(&text, "detail", detail, 8);
    sr_emit_line(&text, 1);
#if defined(__ANDROID__)
    /* The tombstone (crash buffer) then names the cause when the log has rotated. */
    android_set_abort_message(text.buffer);
#endif
}

static void sr_emit_thread(const struct sr_guest_snapshot *snapshot) {
    struct sr_text text;
    sr_line_start(&text, "thread");
    if (snapshot->context != NULL) {
        sr_field_decimal(&text, "ordinal", snapshot->context->thread_ordinal);
        sr_field_hex(&text, "stack-low", snapshot->context->stack_low, 8);
        sr_field_hex(&text, "stack-high", snapshot->context->stack_high, 8);
    } else {
        sr_text_string(&text, " unavailable");
    }
    sr_emit_line(&text, 1);
}

static void sr_emit_pc(const struct sr_guest_snapshot *snapshot) {
    struct sr_text text;
    sr_line_start(&text, "pc");
    if (snapshot->guest_pc_known) {
        sr_field_hex(&text, "guest", snapshot->r[15], 8);
        sr_text_string(&text, " isa=");
        sr_text_string(&text, (snapshot->r[15] & 1U) != 0 ? "thumb" : "arm");
    } else {
        sr_text_string(&text, " guest=unknown isa=unknown");
    }
    sr_text_string(&text, " source=");
    sr_text_string(&text, sr_pc_source_name(snapshot->guest_pc_source));
    const struct sr_runtime_tables *tables = snapshot->tables;
    if (tables == NULL && snapshot->host_pc != 0) {
        tables = sr_tables_for_host(snapshot->host_pc);
        if (tables == NULL) tables = sr_native_tables_for_host(snapshot->host_pc);
    }
    if (tables != NULL) {
        sr_text_string(&text, " library=");
        sr_text_string(&text, tables->library_name);
    } else {
        sr_text_string(&text, " library=runtime");
    }
    if (snapshot->host_pc != 0 && tables != NULL) {
        const int64_t offset =
            (int64_t)snapshot->host_pc - (int64_t)(uintptr_t)tables->host_anchor;
        sr_text_string(&text, " host-offset=");
        if (offset < 0) {
            sr_text_string(&text, "-");
            sr_text_hex(&text, (uint64_t)(-offset), 8);
        } else {
            sr_text_hex(&text, (uint64_t)offset, 8);
        }
    } else {
        sr_text_string(&text, " host-offset=unknown");
    }
    sr_emit_line(&text, 1);
}

static void sr_emit_registers(const struct sr_guest_snapshot *snapshot) {
    for (uint32_t first = 0; first < 16; first += 4) {
        struct sr_text text;
        sr_line_start(&text, "registers");
        for (uint32_t index = first; index < first + 4; ++index) {
            sr_text_string(&text, " r");
            sr_text_decimal(&text, index);
            sr_text_string(&text, "=0x");
            sr_text_hex(&text, snapshot->r[index], 8);
        }
        sr_emit_line(&text, 1);
    }
    struct sr_text flags;
    sr_line_start(&flags, "flags");
    sr_field_decimal(&flags, "N", (snapshot->nzcv >> 3) & 1U);
    sr_field_decimal(&flags, "Z", (snapshot->nzcv >> 2) & 1U);
    sr_field_decimal(&flags, "C", (snapshot->nzcv >> 1) & 1U);
    sr_field_decimal(&flags, "V", snapshot->nzcv & 1U);
    sr_field_decimal(&flags, "Q", snapshot->q_flag != 0);
    sr_field_hex(&flags, "GE", snapshot->ge_bits, 1);
    sr_field_hex(&flags, "FPSCR", snapshot->fpscr, 8);
    sr_emit_line(&flags, 1);
    if (!snapshot->vectors_known) return;
    struct sr_text view;
    sr_line_start(&view, "vectors");
    if (snapshot->vfp_layout == SR_VFP_LAYOUT_PACKED) {
        sr_text_string(&view, " layout=packed");
    } else if (snapshot->vfp_layout == SR_VFP_LAYOUT_SCALAR_LANES) {
        sr_text_string(&view, " layout=scalar-lanes unrepresented=q8-q15");
    } else {
        sr_text_string(&view, " layout=unknown view=host-v0-v15");
    }
    sr_emit_line(&view, 1);
    const uint32_t count = snapshot->vfp_layout == SR_VFP_LAYOUT_SCALAR_LANES ? 8U : 16U;
    for (uint32_t index = 0; index < count; ++index) {
        struct sr_text vector;
        sr_line_start(&vector, "vector q");
        sr_text_decimal(&vector, index);
        sr_text_string(&vector, "=0x");
        for (int byte = 15; byte >= 0; --byte) sr_text_hex(&vector, snapshot->q[index][byte], 2);
        sr_emit_line(&vector, 1);
    }
}

static void sr_emit_fault(const struct sr_guest_snapshot *snapshot) {
    if (!snapshot->fault_known) return;
    struct sr_text text;
    sr_line_start(&text, "fault");
    if (snapshot->fault_is_guest) {
        if (snapshot->fault_address >= (UINT64_C(1) << 32)) {
            sr_text_string(&text, " guest=high-guard+");
            sr_text_hex(&text, snapshot->fault_address - (UINT64_C(1) << 32), 8);
        } else {
            sr_field_hex(&text, "guest", snapshot->fault_address, 8);
        }
    } else {
        sr_field_hex(&text, "host", snapshot->fault_address, 16);
    }
#ifdef SR_M0_DIAGNOSTIC
    if (snapshot->reserved != UINT32_MAX) {
        sr_field_hex(&text, "access-guest", snapshot->reserved, 8);
    }
#endif
    sr_emit_line(&text, 1);
}

static void sr_emit_ehabi(const struct sr_guest_snapshot *snapshot) {
    struct sr_text text;
    sr_line_start(&text, "ehabi");
    uint32_t frames[SR_BACKTRACE_LIMIT];
    const int count = snapshot->guest_pc_known ?
        sr_ehabi_backtrace(snapshot->r, frames, SR_BACKTRACE_LIMIT) : 0;
    sr_field_decimal(&text, "frames", count);
    for (int index = 0; index < count; ++index) {
        sr_text_string(&text, " 0x");
        sr_text_hex(&text, frames[index], 8);
    }
    sr_emit_line(&text, 1);
}

/* Read only bounded, registered guest memory; never dereference guest values as
 * host pointers or allocate while reporting a signal. */
static void sr_emit_guest_words(const char *label, uint32_t base, uint32_t count) {
    for (uint32_t first = 0; first < count; first += 4) {
        struct sr_text text;
        sr_line_start(&text, "memory");
        sr_text_string(&text, " ");
        sr_text_string(&text, label);
        sr_field_hex(&text, "base", base, 8);
        sr_field_decimal(&text, "offset", first * 4);
        for (uint32_t index = first; index < first + 4 && index < count; ++index) {
            uint32_t value;
            const uint64_t address = (uint64_t)base + index * 4;
            if (address > UINT32_MAX || !sr_guest_read_u32((uint32_t)address, &value)) {
                sr_text_string(&text, " unreadable");
                sr_emit_line(&text, 1);
                return;
            }
            sr_text_string(&text, " 0x");
            sr_text_hex(&text, value, 8);
        }
        sr_emit_line(&text, 1);
    }
}

static void sr_emit_frame_chain(const struct sr_guest_snapshot *snapshot) {
    struct sr_text text;
    sr_line_start(&text, "frame-chain");
    uintptr_t fp = snapshot->host_fp;
    uint32_t count = 0;
    while (fp != 0 && count < SR_BACKTRACE_LIMIT && (fp & 15U) == 0 &&
           fp >= snapshot->host_sp && fp - snapshot->host_sp < SR_HOST_STACK_LIMIT) {
        const uintptr_t *frame = (const uintptr_t *)fp;
        const uintptr_t previous = frame[0];
        const uintptr_t return_address = frame[1];
        if (!sr_pc_in_generated(return_address) && !sr_pc_in_entry(return_address)) break;
        sr_text_string(&text, " 0x");
        const uint32_t guest = sr_host_to_guest((const void *)(return_address >= 4 ?
                                                               return_address - 4 : 0));
        sr_text_hex(&text, guest, 8);
        if (guest == 0) {
            const uintptr_t call_site = return_address >= 4 ? return_address - 4 : 0;
            const struct sr_runtime_tables *owner = sr_tables_for_host(call_site);
            if (owner != NULL) {
                const int64_t offset = (int64_t)call_site -
                    (int64_t)(uintptr_t)owner->host_anchor;
                sr_text_string(&text, " [library=");
                sr_text_string(&text, owner->library_name);
                sr_text_string(&text, " host-offset=");
                if (offset < 0) sr_text_string(&text, "-");
                sr_text_hex(&text, offset < 0 ? (uint64_t)(-offset) : (uint64_t)offset, 8);
                sr_text_string(&text, "]");
            }
        }
        ++count;
        if (previous <= fp) break;
        fp = previous;
    }
    sr_field_decimal(&text, "frames", count);
    sr_emit_line(&text, 1);
}

static void sr_emit_shadow(const struct sr_guest_snapshot *snapshot) {
    struct sr_text text;
    sr_line_start(&text, "shadow-stack");
    uint32_t count = 0;
    const struct sr_shadow_record *record = snapshot->context != NULL ?
        (const void *)(uintptr_t)snapshot->context->shadow_stack_pointer : NULL;
    while (record != NULL && count < SR_BACKTRACE_LIMIT) {
        sr_text_string(&text, " [kind=");
        sr_text_decimal(&text, record->kind);
        sr_text_string(&text, " sp=0x");
        sr_text_hex(&text, record->guest_sp_high, 8);
        if (record->function != NULL) {
            sr_text_string(&text, " fn=0x");
            sr_text_hex(&text, record->function->guest_low, 8);
            sr_text_string(&text, "..0x");
            sr_text_hex(&text, record->function->guest_high, 8);
        }
        sr_text_string(&text, "]");
        record = record->link;
        ++count;
    }
    sr_field_decimal(&text, "records", count);
    sr_emit_line(&text, 1);
}

__attribute__((noreturn)) void sr_trap_fatal(uint32_t code, const char *reason,
                                             uint32_t detail,
                                             const struct sr_guest_snapshot *given) {
    if (atomic_flag_test_and_set_explicit(&sr_reporting, memory_order_acq_rel)) {
        for (;;) pause();
    }
    struct sr_guest_snapshot empty;
    const struct sr_guest_snapshot *snapshot = given;
    if (snapshot == NULL) {
        memset(&empty, 0, sizeof(empty));
        empty.context = sr_thread_context_peek();
        snapshot = &empty;
    }
    sr_emit_header(code, reason, detail);
    sr_emit_thread(snapshot);
    sr_emit_pc(snapshot);
    sr_emit_registers(snapshot);
    sr_emit_fault(snapshot);
    if (code == SR_FATAL_GUEST_FAULT) {
        sr_emit_guest_words("r0", snapshot->r[0], 8);
        sr_emit_guest_words("r4", snapshot->r[4], 8);
        sr_emit_guest_words("sp", snapshot->r[13], 32);
    }
    sr_emit_ehabi(snapshot);
    sr_emit_frame_chain(snapshot);
    sr_emit_shadow(snapshot);
    struct sr_text closing;
    sr_line_start(&closing, "end");
    sr_emit_line(&closing, 1);
    /* Not SIG_DFL: that bypasses Android's crash handler, so the exit has no
     * tombstone and is recorded as a plain signal. Never a guest handler. */
    sigaction(SIGABRT, &sr_abort_previous, NULL);
    abort();
}

static void sr_chain_signal(int signal_number, siginfo_t *info, void *opaque) {
    uint32_t index = 0;
    while (index < SR_SIGNAL_COUNT && sr_signals[index] != signal_number) ++index;
    if (index == SR_SIGNAL_COUNT) return;
    const struct sigaction *previous = &sr_previous[index];
    if (previous->sa_handler == SIG_IGN) return;
    if (previous->sa_handler == SIG_DFL || previous->sa_handler == NULL) {
        sigaction(signal_number, previous, NULL);
        return;
    }
    if ((previous->sa_flags & SA_SIGINFO) != 0) previous->sa_sigaction(signal_number, info, opaque);
    else previous->sa_handler(signal_number);
}

static void sr_signal_handler(int signal_number, siginfo_t *info, void *opaque) {
    ucontext_t *context = opaque;
    const uintptr_t pc = (uintptr_t)context->uc_mcontext.pc;
    uint32_t immediate = 0;
    uint32_t brk_word = 0;
    const bool owns_guest_word = sr_pc_in_generated(pc) || sr_pc_in_entry(pc);
    const bool contract_brk = signal_number == SIGTRAP &&
        sr_decode_brk(pc, owns_guest_word, &immediate, &brk_word);
    if (!sr_pc_in_generated(pc) && !sr_pc_in_entry(pc) && !contract_brk) {
        sr_chain_signal(signal_number, info, opaque);
        return;
    }

    struct sr_guest_snapshot snapshot;
    sr_snapshot_ucontext(&snapshot, context, pc);
    /* Native thunk BRKs have instructions, not ARM32 literals, after them.
       A mapped alignment trap keeps the host-map guest PC of the snapshot. */
    if (contract_brk && owns_guest_word && immediate != SR_MAPPED_ALIGNMENT_BRK) {
        snapshot.r[15] = brk_word;
        snapshot.guest_pc_known = 1;
        snapshot.guest_pc_source = SR_PC_BRK_WORD;
    }
    if ((signal_number == SIGSEGV || signal_number == SIGBUS) &&
        info != NULL && info->si_addr != NULL) {
        snapshot.fault_known = 1;
        const uintptr_t address = (uintptr_t)info->si_addr;
        const uintptr_t base = (uintptr_t)sr_state.window;
        if (base != 0 && address >= base && address - base < SR_WINDOW_RESERVATION) {
            snapshot.fault_is_guest = 1;
            snapshot.fault_address = address - base;
        } else {
            snapshot.fault_address = address;
        }
    }
    if (contract_brk) {
        if (immediate == SR_GUEST_UNDEFINED_BRK) {
            snapshot.fault_known = 1;
            snapshot.fault_is_guest = 1;
            snapshot.fault_address = brk_word;
            sr_trap_fatal(SR_FATAL_GUEST_FAULT, "guest undefined instruction", SIGILL, &snapshot);
        }
        if (immediate == SR_MEMORY_ALIGNMENT_BRK || immediate == SR_MAPPED_ALIGNMENT_BRK) {
            const uintptr_t address = (uintptr_t)context->uc_mcontext.regs[12];
            uint32_t guest_address;
            if (!sr_guest_address_in_window(address, &guest_address)) {
                sr_trap_fatal(SR_FATAL_RUNTIME, "invalid alignment fault address", address, &snapshot);
            }
            snapshot.fault_known = 1;
            snapshot.fault_is_guest = 1;
            snapshot.fault_address = guest_address;
            sr_trap_fatal(SR_FATAL_GUEST_FAULT, "guest alignment fault", SIGBUS, &snapshot);
        }
        sr_trap_fatal(immediate, "translated BRK trap",
                      snapshot.guest_pc_known ? brk_word : 0, &snapshot);
    }
    if (signal_number == SIGSEGV || signal_number == SIGBUS) {
        sr_trap_fatal(SR_FATAL_GUEST_FAULT, "guest memory fault", signal_number, &snapshot);
    }
    sr_trap_fatal(SR_FATAL_RUNTIME, "runtime signal", signal_number, &snapshot);
}

void sr_trap_install(void) {
    bool expected = false;
    if (!atomic_compare_exchange_strong(&sr_handlers_installed, &expected, true)) return;
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_sigaction = sr_signal_handler;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGABRT, NULL, &sr_abort_previous) != 0) {
        memset(&sr_abort_previous, 0, sizeof(sr_abort_previous));
        sr_abort_previous.sa_handler = SIG_DFL;
    }
    for (uint32_t index = 0; index < SR_SIGNAL_COUNT; ++index) {
        sigaddset(&action.sa_mask, sr_signals[index]);
    }
    for (uint32_t index = 0; index < SR_SIGNAL_COUNT; ++index) {
        if (sigaction(sr_signals[index], &action, &sr_previous[index]) != 0) {
            memset(&sr_previous[index], 0, sizeof(sr_previous[index]));
            sr_previous[index].sa_handler = SIG_DFL;
        }
    }
}
