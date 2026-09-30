#include "instance_oracle_abi.h"
#include "instance_oracle_trampoline_bytes.h"
#include "sha256.h"
#include "oracle_signal_stack.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/user.h>
#include <time.h>
#include <unistd.h>
#include <utility>
#include <vector>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the SR instance oracle must be built for little-endian 32-bit ARM"
#endif

namespace {
constexpr size_t kMaximumInputBytes = 16U * 1024U * 1024U;
constexpr size_t kMaximumOutputBytes = 64U * 1024U * 1024U;
constexpr uint32_t kMaximumInstances = 4096U;
constexpr uint32_t kMaximumPages = 4096U;
constexpr uint32_t kMaximumLandings = 4096U;
constexpr uint64_t kMaximumVectors = 1000000U;
constexpr uint32_t kMaximumCaptureAttempts = 3U;
constexpr size_t kSignalStackBytes = 64U * 1024U;
constexpr uint32_t kVfpMagic = UINT32_C(0x56465001);
constexpr uint32_t kArmUdf = UINT32_C(0xe7f000f0);
constexpr uint16_t kThumbUdf = UINT16_C(0xde00);
/* Execution semantics 11: one 4-aligned word that is UDF #0xde0 in ARM state
   and UDF #0xf0 in Thumb state, so a landing traps in either ISA and the
   CPSR T bit reports which one the instance selected. */
constexpr uint32_t kDualUdf = UINT32_C(0xe7f0def0);
constexpr uint32_t kLandingIsaDual = UINT32_C(4);
constexpr uint32_t kCpsrThumb = UINT32_C(0x20);
constexpr uint32_t kControlProfileFirst = UINT32_C(4);
constexpr uint32_t kControlProfileLast = UINT32_C(6);
constexpr uint32_t kFailureVectorBits = 20U;
constexpr uint32_t kFailureVectorMask = (UINT32_C(1) << kFailureVectorBits) - 1U;
constexpr uint32_t kDifferenceCore = UINT32_C(1) << 0U;
constexpr uint32_t kDifferenceFlags = UINT32_C(1) << 1U;
constexpr uint32_t kDifferenceFpscr = UINT32_C(1) << 2U;
constexpr uint32_t kDifferenceVectors = UINT32_C(1) << 3U;
constexpr uint32_t kDifferenceOutcome = UINT32_C(1) << 4U;
constexpr uint32_t kDifferenceSignal = UINT32_C(1) << 5U;
constexpr uint32_t kDifferenceTrapBinding = UINT32_C(1) << 6U;
constexpr uint32_t kDifferenceFaultAddress = UINT32_C(1) << 7U;
constexpr uint32_t kDifferenceGuestPc = UINT32_C(1) << 8U;
constexpr uint32_t kDifferenceControl = UINT32_C(1) << 9U;
constexpr uint32_t kDifferenceMemory = UINT32_C(1) << 10U;

stack_t g_signal_stack{};

struct RangeSegment {
    uintptr_t start;
    uintptr_t end;
};

constexpr std::array<RangeSegment, 2> kRangeSegments{{
    {UINT32_C(0x00010000), UINT32_C(0x01000000)},
    {UINT32_C(0x10000000), UINT32_C(0x2c000000)},
}};

struct alignas(8) OracleLaunch {
    uint32_t core_and_pc[16];
    uint32_t cpsr_flags;
    uint32_t fpscr;
    uint8_t vectors[SR_EXEC_VECTOR_BYTES];
};

static_assert(sizeof(OracleLaunch) == 328U, "oracle launch ABI drift");
static_assert(offsetof(OracleLaunch, vectors) == 72U, "oracle launch vector offset drift");

struct ArmVfpSignalFrame {
    uint32_t magic;
    uint32_t size;
    user_vfp state;
    user_vfp_exc exception;
};

struct MappedPage {
    const sr_oracle_page_v1* record;
    uint8_t* address;
    const uint8_t* source;
    std::vector<uint8_t> baseline;
};

struct CapturedVector {
    sr_exec_observation_v1 observation{};
    std::vector<sr_exec_memory_change_v1> changes;
};

using OracleRun = void (*)(const void*);

struct OracleTrampolines {
    void* mapping = MAP_FAILED;
    size_t mapping_size = 0U;
    OracleRun arm = nullptr;
    OracleRun thumb = nullptr;
};

static sigjmp_buf g_recovery;
static volatile sig_atomic_t g_armed;
static volatile sig_atomic_t g_capture_valid;
static sr_exec_observation_v1* g_observation;
static const sr_oracle_instance_v1* g_instance;
static const sr_oracle_landing_v1* g_landings;
static size_t g_landing_count;
static uint32_t g_fallthrough;

template <typename T>
const T* array_at(const std::vector<uint8_t>& bytes, uint32_t offset, uint32_t count) {
    const uint64_t size = static_cast<uint64_t>(sizeof(T)) * count;
    if (offset > bytes.size() || size > bytes.size() - offset) return nullptr;
    return reinterpret_cast<const T*>(bytes.data() + offset);
}

bool read_all(int fd, void* destination, size_t size) {
    auto* output = static_cast<uint8_t*>(destination);
    while (size != 0U) {
        const ssize_t count = read(fd, output, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        output += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

bool write_all(int fd, const void* source, size_t size) {
    const auto* input = static_cast<const uint8_t*>(source);
    while (size != 0U) {
        const ssize_t count = write(fd, input, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        input += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

uint64_t elapsed_nanoseconds(const timespec& begin, const timespec& end) {
    int64_t seconds = static_cast<int64_t>(end.tv_sec) - begin.tv_sec;
    int64_t nanos = static_cast<int64_t>(end.tv_nsec) - begin.tv_nsec;
    if (nanos < 0) {
        --seconds;
        nanos += INT64_C(1000000000);
    }
    if (seconds < 0) return 0U;
    return static_cast<uint64_t>(seconds) * UINT64_C(1000000000) +
        static_cast<uint64_t>(nanos);
}

bool supports_map_fixed_noreplace() {
    void* occupied = mmap(nullptr, UINT32_C(0x10000), PROT_NONE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (occupied == MAP_FAILED) return false;
    errno = 0;
    void* duplicate = mmap(occupied, UINT32_C(0x10000), PROT_NONE,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    const bool supported = duplicate == MAP_FAILED && errno == EEXIST;
    if (duplicate != MAP_FAILED) munmap(duplicate, UINT32_C(0x10000));
    munmap(occupied, UINT32_C(0x10000));
    return supported;
}

void* reserve_exact(uintptr_t address, size_t size, bool fixed_noreplace) {
    const int flags = MAP_PRIVATE | MAP_ANONYMOUS |
        (fixed_noreplace ? MAP_FIXED_NOREPLACE : 0);
    void* result = mmap(reinterpret_cast<void*>(address), size, PROT_NONE, flags, -1, 0);
    if (result != MAP_FAILED && reinterpret_cast<uintptr_t>(result) == address) return result;
    if (result != MAP_FAILED) munmap(result, size);
    return MAP_FAILED;
}

bool reserve_guest_ranges(std::array<void*, 2>* reservations) {
    reservations->fill(MAP_FAILED);
    const bool fixed_noreplace = supports_map_fixed_noreplace();
    for (size_t index = 0; index < kRangeSegments.size(); ++index) {
        const RangeSegment& segment = kRangeSegments[index];
        (*reservations)[index] = reserve_exact(
            segment.start, segment.end - segment.start, fixed_noreplace);
        if ((*reservations)[index] == MAP_FAILED) return false;
    }
    return true;
}

bool map_trampolines(const std::vector<uint8_t>& input,
                     const sr_oracle_input_header_v1& header,
                     OracleTrampolines* result) {
    if (header.arm_trampoline_size != SR_ORACLE_TRAMPOLINE_SIZE ||
        header.thumb_trampoline_size != SR_ORACLE_TRAMPOLINE_SIZE ||
        header.trampolines_offset > input.size() ||
        header.arm_trampoline_size > input.size() - header.trampolines_offset ||
        header.thumb_trampoline_size > input.size() - header.trampolines_offset -
            header.arm_trampoline_size) return false;
    const uint8_t* arm = input.data() + header.trampolines_offset;
    const uint8_t* thumb = arm + header.arm_trampoline_size;
    if (memcmp(arm, SR_ORACLE_TRAMPOLINE_BYTES, SR_ORACLE_TRAMPOLINE_SIZE) != 0 ||
        memcmp(thumb, SR_ORACLE_TRAMPOLINE_BYTES, SR_ORACLE_TRAMPOLINE_SIZE) != 0) return false;
    const long page_size_value = sysconf(_SC_PAGESIZE);
    if (page_size_value <= 0 ||
        static_cast<size_t>(page_size_value) < SR_ORACLE_TRAMPOLINE_SIZE * 2U) return false;
    result->mapping_size = static_cast<size_t>(page_size_value);
    result->mapping = mmap(nullptr, result->mapping_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (result->mapping == MAP_FAILED) return false;
    auto* code = static_cast<uint8_t*>(result->mapping);
    memcpy(code, arm, SR_ORACLE_TRAMPOLINE_SIZE);
    memcpy(code + SR_ORACLE_TRAMPOLINE_SIZE, thumb, SR_ORACLE_TRAMPOLINE_SIZE);
    __builtin___clear_cache(reinterpret_cast<char*>(code),
                            reinterpret_cast<char*>(code + SR_ORACLE_TRAMPOLINE_SIZE * 2U));
    if (mprotect(result->mapping, result->mapping_size, PROT_READ | PROT_EXEC) != 0) {
        munmap(result->mapping, result->mapping_size);
        result->mapping = MAP_FAILED;
        return false;
    }
    result->arm = reinterpret_cast<OracleRun>(code);
    result->thumb = reinterpret_cast<OracleRun>(code + SR_ORACLE_TRAMPOLINE_SIZE);
    return true;
}

void release_trampolines(OracleTrampolines* trampolines) {
    if (trampolines->mapping != MAP_FAILED) {
        munmap(trampolines->mapping, trampolines->mapping_size);
        trampolines->mapping = MAP_FAILED;
    }
}

void release_guest_ranges(const std::array<void*, 2>& reservations) {
    for (size_t index = 0; index < reservations.size(); ++index) {
        if (reservations[index] != MAP_FAILED) {
            munmap(reservations[index], kRangeSegments[index].end - kRangeSegments[index].start);
        }
    }
}

bool range_is_owned(uint32_t address, uint32_t size) {
    if (size == 0U || address > UINT32_MAX - size) return false;
    const uintptr_t end = static_cast<uintptr_t>(address) + size;
    for (const RangeSegment& segment : kRangeSegments) {
        if (address >= segment.start && end <= segment.end) return true;
    }
    return false;
}

/* Execution semantics 11: sr_oracle_landing_v1.control_aux names the owning
   instance ID (0 = every instance in the batch).  Only the executing
   instance's landings are patched and matched, so one instance's landing can
   never overwrite another instance's bytes or relabel its fall-through. */
bool landing_applies(const sr_oracle_landing_v1& landing, uint32_t instance_id) {
    return landing.control_aux == 0U || landing.control_aux == instance_id;
}

uint32_t landing_size(const sr_oracle_landing_v1& landing) {
    return landing.isa == SR_VECTOR_ISA_A32 || landing.isa == kLandingIsaDual ? 4U : 2U;
}

const ArmVfpSignalFrame* find_vfp_frame(const ucontext_t* context) {
    const auto* cursor = reinterpret_cast<const uint8_t*>(context->uc_regspace);
    const auto* end = cursor + sizeof(context->uc_regspace);
    while (cursor + 8U <= end) {
        uint32_t magic = 0U;
        uint32_t size = 0U;
        memcpy(&magic, cursor, sizeof(magic));
        memcpy(&size, cursor + 4U, sizeof(size));
        if (magic == 0U && size == 0U) return nullptr;
        if (size < 8U || size > static_cast<size_t>(end - cursor)) return nullptr;
        if (magic == kVfpMagic && size >= sizeof(ArmVfpSignalFrame)) {
            return reinterpret_cast<const ArmVfpSignalFrame*>(cursor);
        }
        cursor += (size + 7U) & ~size_t(7U);
    }
    return nullptr;
}

void capture_signal(int signal_number, siginfo_t* info, void* raw_context) {
    if (!g_armed || g_observation == nullptr || raw_context == nullptr) _exit(126);
    auto* context = static_cast<ucontext_t*>(raw_context);
    const mcontext_t& machine = context->uc_mcontext;
    uint32_t* core = g_observation->core;
    core[0] = machine.arm_r0;
    core[1] = machine.arm_r1;
    core[2] = machine.arm_r2;
    core[3] = machine.arm_r3;
    core[4] = machine.arm_r4;
    core[5] = machine.arm_r5;
    core[6] = machine.arm_r6;
    core[7] = machine.arm_r7;
    core[8] = machine.arm_r8;
    core[9] = machine.arm_r9;
    core[10] = machine.arm_r10;
    core[11] = machine.arm_fp;
    core[12] = machine.arm_ip;
    core[13] = machine.arm_sp;
    core[14] = machine.arm_lr;
    core[15] = machine.arm_pc;
    g_observation->nzcv = (machine.arm_cpsr >> 28U) & 15U;
    g_observation->q_flag = (machine.arm_cpsr >> 27U) & 1U;
    g_observation->ge_bits = (machine.arm_cpsr >> 16U) & 15U;
    const ArmVfpSignalFrame* vfp = find_vfp_frame(context);
    if (vfp != nullptr) {
        g_observation->fpscr = vfp->state.fpscr;
        memcpy(g_observation->vectors, vfp->state.fpregs, sizeof(g_observation->vectors));
    } else {
        g_capture_valid = 0;
    }
    g_observation->signal_number = static_cast<uint32_t>(signal_number);
    g_observation->guest_pc = machine.arm_pc & ~UINT32_C(1);
    g_observation->fault_guest_address = info == nullptr
        ? SR_EXEC_INVALID_GUEST_ADDRESS
        : static_cast<uint32_t>(reinterpret_cast<uintptr_t>(info->si_addr));
    g_observation->outcome = SR_EXEC_OUTCOME_SIGNAL;
    const uint32_t pc = machine.arm_pc & ~UINT32_C(1);
    if (signal_number == SIGILL && pc == g_fallthrough) {
        g_observation->outcome = SR_EXEC_OUTCOME_FALLTHROUGH;
    } else if (signal_number == SIGILL) {
        for (size_t index = 0; index < g_landing_count; ++index) {
            const sr_oracle_landing_v1& landing = g_landings[index];
            if (!landing_applies(landing, g_instance->instance_id)) continue;
            if ((landing.guest_address & ~UINT32_C(1)) == pc) {
                /* The reported target is the architectural interworking value:
                   the landed address plus the ISA the hardware selected. */
                g_observation->outcome = landing.outcome;
                g_observation->control_target =
                    pc | ((machine.arm_cpsr & kCpsrThumb) != 0U ? 1U : 0U);
                g_observation->control_aux = 0U;
                break;
            }
        }
    }
    if (g_observation->outcome != SR_EXEC_OUTCOME_SIGNAL) {
        g_observation->signal_number = 0U;
        g_observation->fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    }
    g_armed = 0;
    siglongjmp(g_recovery, 1);
}

bool install_signal_capture(std::array<struct sigaction, 5>* previous,
                            stack_t* previous_stack, void** signal_mapping) {
    *signal_mapping = mmap(nullptr, kSignalStackBytes, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (*signal_mapping == MAP_FAILED) return false;
    stack_t signal_stack{};
    signal_stack.ss_sp = *signal_mapping;
    signal_stack.ss_size = kSignalStackBytes;
    if (armport_arm_oracle_signal_stack(&signal_stack, previous_stack) != 0) return false;
    g_signal_stack = signal_stack;
    static constexpr std::array<int, 5> signals{{SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}};
    struct sigaction action{};
    action.sa_sigaction = capture_signal;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    for (size_t index = 0; index < signals.size(); ++index) {
        if (sigaction(signals[index], &action, &(*previous)[index]) != 0) {
            while (index != 0U) {
                --index;
                sigaction(signals[index], &(*previous)[index], nullptr);
            }
            sigaltstack(previous_stack, nullptr);
            return false;
        }
    }
    return true;
}

void restore_signal_capture(const std::array<struct sigaction, 5>& previous,
                            const stack_t& previous_stack, void* signal_mapping) {
    static constexpr std::array<int, 5> signals{{SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}};
    for (size_t index = 0; index < signals.size(); ++index) {
        sigaction(signals[index], &previous[index], nullptr);
    }
    sigaltstack(&previous_stack, nullptr);
    if (signal_mapping != MAP_FAILED) munmap(signal_mapping, kSignalStackBytes);
}

int page_protection(uint32_t permissions) {
    int result = 0;
    if ((permissions & SR_ORACLE_PAGE_READ) != 0U) result |= PROT_READ;
    if ((permissions & SR_ORACLE_PAGE_WRITE) != 0U) result |= PROT_WRITE;
    if ((permissions & SR_ORACLE_PAGE_EXECUTE) != 0U) result |= PROT_EXEC;
    return result;
}

bool map_input_pages(const std::vector<uint8_t>& input,
                     const sr_oracle_page_v1* pages, uint32_t page_count,
                     uint32_t data_offset, std::vector<MappedPage>* mapped) {
    const long page_size_value = sysconf(_SC_PAGESIZE);
    if (page_size_value <= 0) return false;
    const uint32_t page_size = static_cast<uint32_t>(page_size_value);
    mapped->reserve(page_count);
    uint64_t previous_end = 0U;
    uint32_t expected_content_offset = data_offset;
    for (uint32_t index = 0; index < page_count; ++index) {
        const sr_oracle_page_v1& page = pages[index];
        if (page.guest_address % page_size != 0U || page.size % page_size != 0U ||
            !range_is_owned(page.guest_address, page.size) ||
            page.permissions == 0U || (page.permissions & ~UINT32_C(7)) != 0U ||
            page.content_offset != expected_content_offset ||
            page.content_offset > input.size() || page.size > input.size() - page.content_offset ||
            static_cast<uint64_t>(page.guest_address) < previous_end) return false;
        previous_end = static_cast<uint64_t>(page.guest_address) + page.size;
        expected_content_offset += page.size;
        uint8_t* address = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(page.guest_address));
        if (mprotect(address, page.size, PROT_READ | PROT_WRITE) != 0) return false;
        const uint8_t* source = input.data() + page.content_offset;
        memcpy(address, source, page.size);
        mapped->push_back(MappedPage{&page, address, source, {}});
    }
    return expected_content_offset == input.size();
}

MappedPage* containing_page(std::vector<MappedPage>* pages, uint32_t address, uint32_t size,
                            uint32_t required_permission) {
    for (MappedPage& page : *pages) {
        if ((page.record->permissions & required_permission) != required_permission) continue;
        if (address >= page.record->guest_address &&
            static_cast<uint64_t>(address) + size <=
                static_cast<uint64_t>(page.record->guest_address) + page.record->size) return &page;
    }
    return nullptr;
}

bool patch_bytes(std::vector<MappedPage>* pages, uint32_t address,
                 const void* bytes, uint32_t size) {
    if (size == 0U || address > UINT32_MAX - (size - 1U)) return false;
    const auto* source = static_cast<const uint8_t*>(bytes);
    uint32_t cursor = address;
    uint32_t remaining = size;
    while (remaining != 0U) {
        MappedPage* page = containing_page(
            pages, cursor, 1U, SR_ORACLE_PAGE_EXECUTE);
        if (page == nullptr) return false;
        const uint32_t offset = cursor - page->record->guest_address;
        const uint32_t count = std::min(remaining, page->record->size - offset);
        memcpy(page->baseline.data() + offset, source, count);
        cursor += count;
        source += count;
        remaining -= count;
    }
    return true;
}

void complete_guest_memory_accesses() {
    /* A synchronous trap is a precise architectural cutpoint, but it is not
       a data-memory barrier.  Drain a guest store before observing page bytes
       or restoring those pages for the next capture. */
    __asm__ __volatile__("dsb sy" ::: "memory");
}

void synchronize_restored_guest_pages() {
    /* Publish restored data and instruction bytes before entering guest code.
       The explicit barriers also keep a completed store from the preceding
       capture from becoming visible after this capture's baseline restore. */
    __asm__ __volatile__("dsb sy\n\tisb" ::: "memory");
}

bool is_word_strex(const sr_oracle_instance_v1& instance) {
    if (instance.isa != SR_VECTOR_ISA_A32 || instance.encoding_size != 4U) return false;
    uint32_t word = 0U;
    memcpy(&word, instance.encoding, sizeof(word));
    return (word & UINT32_C(0x0ff00ff0)) == UINT32_C(0x01800f90);
}

bool is_seeded_strex(const sr_oracle_instance_v1& instance) {
    return (instance.reserved0[0] & UINT8_C(0x80)) != 0U || is_word_strex(instance);
}

bool prepare_instance_pages(const sr_oracle_instance_v1& instance,
                            const sr_oracle_landing_v1* landings, uint32_t landing_count,
                            std::vector<MappedPage>* pages, uint32_t* entry,
                            uint32_t* exclusive_entry, uint32_t* fallthrough) {
    for (MappedPage& page : *pages) {
        page.baseline.assign(page.source, page.source + page.record->size);
    }
    if (!patch_bytes(pages, instance.guest_pc, instance.encoding, instance.encoding_size)) return false;
    *exclusive_entry = *entry = instance.guest_pc;
    const uint32_t arm_udf = kArmUdf;
    const uint16_t thumb_udf = kThumbUdf;
    *fallthrough = instance.guest_pc + instance.encoding_size;
    if (instance.isa == SR_VECTOR_ISA_A32) {
        if (!patch_bytes(pages, *fallthrough, &arm_udf, sizeof(arm_udf))) return false;
        *entry = instance.guest_pc;
    } else {
        if (!patch_bytes(pages, *fallthrough, &thumb_udf, sizeof(thumb_udf))) return false;
        *entry = instance.guest_pc | 1U;
        if (instance.it_condition != UINT8_C(0xff)) {
            if (instance.guest_pc < 2U || instance.it_condition > 13U || instance.it_mask == 0U ||
                instance.it_mask > 15U) return false;
            const uint16_t it = static_cast<uint16_t>(UINT16_C(0xbf00) |
                static_cast<uint16_t>(instance.it_condition << 4U) | instance.it_mask);
            if (!patch_bytes(pages, instance.guest_pc - 2U, &it, sizeof(it))) return false;
            *entry = (instance.guest_pc - 2U) | 1U;
        } else if (instance.it_mask != 0U) {
            return false;
        }
    }
    if (is_seeded_strex(instance)) {
        if (!is_word_strex(instance) || instance.guest_pc < 4U) return false;
        uint32_t word = 0U;
        memcpy(&word, instance.encoding, sizeof(word));
        if ((word & UINT32_C(0x0ff00ff0)) != UINT32_C(0x01800f90)) return false;
        const uint32_t rn = word >> 16U & 15U;
        const uint32_t rt = word & 15U;
        /* Some ARM32 translation runtimes do not preserve a hardware
           exclusive reservation across dynamically mapped guest pages.  The
           seeded case is deliberately restricted to word STREX, so use the
           equivalent conditional STR/MOV pair: the store preserves the
           mapped and faulting address behavior, while MOV supplies the
           architectural success status. */
        const uint32_t store = (word & UINT32_C(0xf0000000)) |
            UINT32_C(0x05800000) | rn << 16U | rt << 12U;
        *exclusive_entry = instance.guest_pc - 4U;
        if (!patch_bytes(pages, *exclusive_entry, &store, sizeof(store))) return false;
    }
    /* Bytes the instance itself owns: optional IT prefix, the instruction,
       and its fall-through trap.  A landing may not overlap them. */
    const uint32_t owned_start = instance.it_condition != UINT8_C(0xff)
        ? instance.guest_pc - 2U : instance.guest_pc;
    const uint32_t owned_end = *fallthrough +
        (instance.isa == SR_VECTOR_ISA_A32 ? 4U : 2U);
    for (uint32_t index = 0; index < landing_count; ++index) {
        const sr_oracle_landing_v1& landing = landings[index];
        if (landing.outcome < SR_EXEC_OUTCOME_BRANCH ||
            landing.outcome > SR_EXEC_OUTCOME_DISPATCH) return false;
        if (!landing_applies(landing, instance.instance_id)) continue;
        const uint32_t address = landing.guest_address & ~UINT32_C(1);
        const uint32_t size = landing_size(landing);
        if (address < owned_end && address + size > owned_start) return false;
        if (landing.isa == SR_VECTOR_ISA_A32) {
            if (!patch_bytes(pages, address, &arm_udf, sizeof(arm_udf))) return false;
        } else if (landing.isa == SR_VECTOR_ISA_T16 || landing.isa == SR_VECTOR_ISA_T32) {
            if (!patch_bytes(pages, address, &thumb_udf, sizeof(thumb_udf))) return false;
        } else if (landing.isa == kLandingIsaDual && address % 4U == 0U) {
            if (!patch_bytes(pages, address, &kDualUdf, sizeof(kDualUdf))) return false;
        } else {
            return false;
        }
    }
    return true;
}

bool restore_pages(std::vector<MappedPage>* pages, bool writable_only) {
    complete_guest_memory_accesses();
    for (MappedPage& page : *pages) {
        if (writable_only &&
            (page.record->permissions & SR_ORACLE_PAGE_WRITE) == 0U) continue;
        /* Give every capture a new anonymous backing generation.  Rewriting a
           long-lived mapping is ordered by the barriers above, but still lets
           a damaged or stale page generation contaminate the paired replay.
           MAP_FIXED is safe here because the complete guest ranges are owned
           by this isolated child and every page was validated inside them. */
        void* replacement = mmap(
            page.address, page.record->size, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (replacement == MAP_FAILED || replacement != page.address) return false;
        memcpy(page.address, page.baseline.data(), page.record->size);
        __builtin___clear_cache(reinterpret_cast<char*>(page.address),
                                reinterpret_cast<char*>(page.address + page.record->size));
        if (mprotect(page.address, page.record->size,
                     page_protection(page.record->permissions)) != 0) return false;
    }
    synchronize_restored_guest_pages();
    return true;
}

bool restore_instance_pages(std::vector<MappedPage>* pages) {
    return restore_pages(pages, false);
}

bool restore_writable_pages(std::vector<MappedPage>* pages) {
    return restore_pages(pages, true);
}

bool capture_memory_changes(std::vector<MappedPage>* pages,
                            std::vector<sr_exec_memory_change_v1>* changes) {
    for (MappedPage& page : *pages) {
        /* A page without guest write permission cannot carry an architectural
           memory delta.  It is activated from the immutable per-instance
           baseline once below and then remains read/execute-only throughout
           every paired replay. */
        if ((page.record->permissions & SR_ORACLE_PAGE_WRITE) == 0U) continue;
        if (mprotect(page.address, page.record->size, PROT_READ | PROT_WRITE) != 0) return false;
        for (uint32_t offset = 0; offset < page.record->size; ++offset) {
            if (page.address[offset] == page.baseline[offset]) continue;
            sr_exec_memory_change_v1 change{};
            change.guest_address = page.record->guest_address + offset;
            change.value = page.address[offset];
            changes->push_back(change);
        }
    }
    return true;
}

CapturedVector execute_vector(const sr_oracle_instance_v1& instance,
                              const sr_exec_state_v1& state,
                              uint32_t vector_index,
                              uint32_t entry, uint32_t exclusive_entry, uint32_t fallthrough,
                              OracleRun trampoline,
                              const sr_oracle_landing_v1* landings, uint32_t landing_count,
                              std::vector<MappedPage>* pages, bool* valid,
                              bool* incomplete_capture) {
    CapturedVector result;
    *incomplete_capture = false;
    result.observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
    if (!restore_writable_pages(pages)) {
        *valid = false;
        return result;
    }
    const bool seeded_success =
        is_seeded_strex(instance) &&
        (state.exclusive_valid != 0U || (vector_index >= 64U && vector_index < 79U));
    if (seeded_success) {
        uint32_t word = 0U;
        memcpy(&word, instance.encoding, sizeof(word));
        const uint32_t rd = word >> 12U & 15U;
        const uint32_t success = (word & UINT32_C(0xf0000000)) |
            UINT32_C(0x03a00000) | rd << 12U;
        if (!patch_bytes(pages, instance.guest_pc, &success, sizeof(success)) ||
            !restore_instance_pages(pages)) {
            *valid = false;
            return result;
        }
    }
    OracleLaunch launch{};
    memcpy(launch.core_and_pc, state.core, sizeof(state.core));
    launch.core_and_pc[15] = seeded_success ? exclusive_entry : entry;
    launch.cpsr_flags = (state.nzcv & 15U) << 28U |
        (state.q_flag & 1U) << 27U | (state.ge_bits & 15U) << 16U;
    launch.fpscr = state.fpscr;
    memcpy(launch.vectors, state.vectors, sizeof(launch.vectors));
    g_observation = &result.observation;
    g_instance = &instance;
    g_landings = landings;
    g_landing_count = landing_count;
    g_fallthrough = fallthrough;
    g_capture_valid = 1;
    if (sigsetjmp(g_recovery, 1) == 0) {
        if (armport_arm_oracle_signal_stack(&g_signal_stack, nullptr) != 0) {
            g_observation = nullptr;
            g_instance = nullptr;
            *valid = false;
            return result;
        }
        g_armed = 1;
        trampoline(&launch);
        g_armed = 0;
        if (seeded_success) patch_bytes(pages, instance.guest_pc,
                                        instance.encoding, instance.encoding_size);
        *valid = false;
        return result;
    }
    if (!g_capture_valid) {
        *valid = false;
        *incomplete_capture = true;
    }
    if (seeded_success) {
        uint32_t word = 0U;
        memcpy(&word, instance.encoding, sizeof(word));
        const uint32_t rn = word >> 16U & 15U;
        const uint32_t rd = word >> 12U & 15U;
        const uint32_t rt = word & 15U;
        const uint32_t address = state.core[rn];
        const uint32_t value = state.core[rt];
        MappedPage* page = containing_page(pages, address, sizeof(value),
                                           SR_ORACLE_PAGE_WRITE);
        if (page == nullptr) {
            result.observation.outcome = SR_EXEC_OUTCOME_SIGNAL;
            result.observation.signal_number = SIGSEGV;
            result.observation.fault_guest_address = address;
            result.observation.guest_pc = instance.guest_pc;
            result.observation.core[15] = instance.guest_pc;
        } else {
            const int protection = page_protection(page->record->permissions);
            if (mprotect(page->address, page->record->size,
                         PROT_READ | PROT_WRITE) != 0) {
                *valid = false;
            } else {
                memcpy(page->address + (address - page->record->guest_address),
                       &value, sizeof(value));
                __builtin___clear_cache(reinterpret_cast<char*>(page->address),
                                        reinterpret_cast<char*>(page->address + page->record->size));
                mprotect(page->address, page->record->size, protection);
                result.observation.outcome = SR_EXEC_OUTCOME_FALLTHROUGH;
                result.observation.signal_number = 0U;
                result.observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
                result.observation.guest_pc = instance.guest_pc + instance.encoding_size;
                result.observation.core[15] = result.observation.guest_pc;
                result.observation.core[rd] = 0U;
            }
        }
    }
    g_observation = nullptr;
    g_instance = nullptr;
    complete_guest_memory_accesses();
    if (!capture_memory_changes(pages, &result.changes)) *valid = false;
    if (seeded_success) patch_bytes(pages, instance.guest_pc,
                                    instance.encoding, instance.encoding_size);
    return result;
}

bool captured_equal(const CapturedVector& left, const CapturedVector& right) {
    return memcmp(&left.observation, &right.observation, sizeof(left.observation)) == 0 &&
        left.changes.size() == right.changes.size() &&
        (left.changes.empty() || memcmp(left.changes.data(), right.changes.data(),
            left.changes.size() * sizeof(left.changes[0])) == 0);
}

uint32_t captured_difference_mask(const CapturedVector& left,
                                  const CapturedVector& right) {
    const sr_exec_observation_v1& a = left.observation;
    const sr_exec_observation_v1& b = right.observation;
    uint32_t mask = 0U;
    if (memcmp(a.core, b.core, sizeof(a.core)) != 0) mask |= kDifferenceCore;
    if (a.nzcv != b.nzcv || a.q_flag != b.q_flag || a.ge_bits != b.ge_bits) {
        mask |= kDifferenceFlags;
    }
    if (a.fpscr != b.fpscr) mask |= kDifferenceFpscr;
    if (memcmp(a.vectors, b.vectors, sizeof(a.vectors)) != 0) mask |= kDifferenceVectors;
    if (a.outcome != b.outcome) mask |= kDifferenceOutcome;
    if (a.signal_number != b.signal_number) mask |= kDifferenceSignal;
    if (a.trap_code != b.trap_code || a.instance_id != b.instance_id) {
        mask |= kDifferenceTrapBinding;
    }
    if (a.fault_guest_address != b.fault_guest_address) mask |= kDifferenceFaultAddress;
    if (a.guest_pc != b.guest_pc) mask |= kDifferenceGuestPc;
    if (a.control_target != b.control_target || a.control_aux != b.control_aux) {
        mask |= kDifferenceControl;
    }
    if (a.memory_change_offset != b.memory_change_offset ||
        a.memory_change_count != b.memory_change_count ||
        left.changes.size() != right.changes.size() ||
        (!left.changes.empty() && left.changes.size() == right.changes.size() &&
         memcmp(left.changes.data(), right.changes.data(),
                left.changes.size() * sizeof(left.changes[0])) != 0)) {
        mask |= kDifferenceMemory;
    }
    return mask;
}

bool execute_complete_vector(const sr_oracle_instance_v1& instance,
                             const sr_exec_state_v1& state,
                             uint32_t vector_index,
                             uint32_t entry, uint32_t exclusive_entry,
                             uint32_t fallthrough, OracleRun trampoline,
                             const sr_oracle_landing_v1* landings,
                             uint32_t landing_count,
                             std::vector<MappedPage>* pages,
                             CapturedVector* result) {
    for (uint32_t attempt = 0U; attempt < kMaximumCaptureAttempts; ++attempt) {
        bool valid = true;
        bool incomplete_capture = false;
        CapturedVector candidate = execute_vector(
            instance, state, vector_index, entry, exclusive_entry, fallthrough,
            trampoline, landings, landing_count, pages, &valid,
            &incomplete_capture);
        if (valid) {
            *result = std::move(candidate);
            return true;
        }
        /* A kernel signal frame can exceptionally omit the VFP extension.
           Such a capture contains no reusable architectural evidence.  The
           next attempt restores the immutable page baseline and the complete
           input state before executing again.  Every other capture failure
           remains fail-closed without retry. */
        if (!incomplete_capture) return false;
    }
    return false;
}

void digest_vector(ArmportSha256* digest, const sr_oracle_observation_record_v1& record,
                   const std::vector<sr_exec_memory_change_v1>& changes) {
    sr_oracle_observation_record_v1 normalized = record;
    normalized.observation.memory_change_offset = 0U;
    normalized.observation.memory_change_count = static_cast<uint32_t>(changes.size());
    armport_sha256_update(digest, reinterpret_cast<const uint8_t*>(&normalized), sizeof(normalized));
    if (!changes.empty()) {
        armport_sha256_update(digest, reinterpret_cast<const uint8_t*>(changes.data()),
                              changes.size() * sizeof(changes[0]));
    }
}

bool is_control_vector_profile(const sr_oracle_instance_v1& instance) {
    return instance.reserved0[0] >= kControlProfileFirst &&
        instance.reserved0[0] <= kControlProfileLast;
}

/* Control profiles (semantics 11): reserved0[0] is the kind (4..6),
   reserved0[1] register A, reserved1 bits 0..7 register B (0xff = none) and
   bits 8..15 the ISA policy.  The shared C transform validates the rest. */
bool valid_control_vector_profile(const sr_oracle_instance_v1& instance) {
    if (!is_control_vector_profile(instance) ||
        (instance.reserved1 >> 16U) != 0U) return false;
    sr_exec_state_v1 probe{};
    const uint32_t register_b = instance.reserved1 & UINT32_C(0xff);
    return sr_apply_control_vector_profile_v1(
        instance.reserved0[0], instance.reserved0[1],
        register_b == UINT32_C(0xff) ? UINT32_MAX : register_b,
        instance.reserved1 >> 8U & UINT32_C(0xff), 0U, &probe) == 0;
}

bool valid_memory_vector_profile(const sr_oracle_instance_v1& instance) {
    const uint32_t raw_kind = instance.reserved0[0];
    const uint32_t kind = raw_kind & UINT32_C(0x7f);
    const bool seed_exclusive = (raw_kind & UINT32_C(0x80)) != 0U;
    const uint32_t base = instance.reserved0[1];
    const uint32_t index = instance.reserved1 & UINT32_C(0xff);
    const uint32_t alignment = instance.reserved1 >> 8U & UINT32_C(0xff);
    const uint32_t value = instance.reserved1 >> 16U;
    if (is_control_vector_profile(instance)) return valid_control_vector_profile(instance);
    if (kind == 0U) return !seed_exclusive && base == 0U && instance.reserved1 == 0U;
    if (kind < 1U || kind > 3U ||
        (kind == 3U ? base != UINT32_C(0xff) : base >= 15U) ||
        (index != UINT32_C(0xff) && index >= 15U) ||
        (alignment != 1U && alignment != 2U && alignment != 4U &&
         alignment != 8U && alignment != 16U)) return false;
    if (seed_exclusive) {
        uint32_t word = 0U;
        memcpy(&word, instance.encoding, sizeof(word));
        if (instance.isa != SR_VECTOR_ISA_A32 ||
            (word & UINT32_C(0x0ff00ff0)) != UINT32_C(0x01800f90)) return false;
    }
    if (kind == 3U) return index < 15U;
    return kind == 1U ? index != base : index == base && value == 0U;
}

bool output_fits(uint32_t maximum, size_t instance_count, size_t observation_count,
                 size_t memory_change_count) {
    const uint64_t size = sizeof(sr_oracle_output_header_v1) +
        instance_count * sizeof(sr_oracle_instance_result_v1) +
        observation_count * sizeof(sr_oracle_observation_record_v1) +
        memory_change_count * sizeof(sr_exec_memory_change_v1);
    return size <= maximum && size <= kMaximumOutputBytes && size <= UINT32_MAX;
}

bool emit_failure(uint32_t status, uint32_t instance_id, const timespec& begin,
                  uint32_t failure_detail = 0U) {
    timespec end{};
    clock_gettime(CLOCK_MONOTONIC, &end);
    sr_oracle_output_header_v1 output{};
    output.magic = SR_ORACLE_OUTPUT_MAGIC;
    output.abi_version = SR_ORACLE_ABI_VERSION;
    output.header_size = sizeof(output);
    output.total_size = sizeof(output);
    output.status = status;
    output.instance_results_offset = sizeof(output);
    output.observations_offset = sizeof(output);
    output.memory_changes_offset = sizeof(output);
    output.failure_instance_id = instance_id;
    output.reserved = failure_detail;
    output.elapsed_nanoseconds = elapsed_nanoseconds(begin, end);
    return write_all(STDOUT_FILENO, &output, sizeof(output));
}
}  // namespace

int main() {
    timespec started{};
    clock_gettime(CLOCK_MONOTONIC, &started);
    std::array<void*, 2> reservations{};
    if (!reserve_guest_ranges(&reservations)) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_ADDRESS_BUSY, 0U, started) ? 0 : 74;
    }

    sr_oracle_input_header_v1 header{};
    if (!read_all(STDIN_FILENO, &header, sizeof(header)) ||
        header.magic != SR_ORACLE_INPUT_MAGIC ||
        header.abi_version != SR_ORACLE_ABI_VERSION ||
        header.header_size != sizeof(header) ||
        header.total_size < sizeof(header) || header.total_size > kMaximumInputBytes ||
        header.instance_count == 0U || header.instance_count > kMaximumInstances ||
        header.page_count > kMaximumPages || header.landing_count > kMaximumLandings ||
        (header.flags & ~SR_ORACLE_FLAG_FULL_OBSERVATIONS) != 0U ||
        header.max_output_bytes < sizeof(sr_oracle_output_header_v1) ||
        header.max_output_bytes > kMaximumOutputBytes) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    std::vector<uint8_t> input(header.total_size);
    memcpy(input.data(), &header, sizeof(header));
    if (!read_all(STDIN_FILENO, input.data() + sizeof(header), input.size() - sizeof(header))) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    uint8_t trailing_byte = 0U;
    ssize_t trailing_count = 0;
    do {
        trailing_count = read(STDIN_FILENO, &trailing_byte, 1U);
    } while (trailing_count < 0 && errno == EINTR);
    const uint64_t expected_pages_offset = sizeof(header) +
        static_cast<uint64_t>(header.instance_count) * sizeof(sr_oracle_instance_v1);
    const uint64_t expected_landings_offset = expected_pages_offset +
        static_cast<uint64_t>(header.page_count) * sizeof(sr_oracle_page_v1);
    const uint64_t expected_trampolines_offset = expected_landings_offset +
        static_cast<uint64_t>(header.landing_count) * sizeof(sr_oracle_landing_v1);
    const uint64_t expected_data_offset = expected_trampolines_offset +
        header.arm_trampoline_size + header.thumb_trampoline_size;
    if (trailing_count != 0 || header.instances_offset != sizeof(header) ||
        header.pages_offset != expected_pages_offset ||
        header.landings_offset != expected_landings_offset ||
        header.trampolines_offset != expected_trampolines_offset ||
        header.data_offset != expected_data_offset || expected_data_offset > input.size()) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    const auto* instances = array_at<sr_oracle_instance_v1>(
        input, header.instances_offset, header.instance_count);
    const auto* pages = array_at<sr_oracle_page_v1>(input, header.pages_offset, header.page_count);
    const auto* landings = array_at<sr_oracle_landing_v1>(
        input, header.landings_offset, header.landing_count);
    if (instances == nullptr || pages == nullptr || landings == nullptr ||
        header.data_offset > input.size()) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    OracleTrampolines trampolines;
    if (!map_trampolines(input, header, &trampolines)) {
        release_guest_ranges(reservations);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    uint64_t vector_count = 0U;
    std::vector<uint32_t> instance_ids;
    instance_ids.reserve(header.instance_count);
    for (uint32_t index = 0; index < header.instance_count; ++index) {
        const sr_oracle_instance_v1& instance = instances[index];
        const uint32_t expected_size = instance.isa == SR_VECTOR_ISA_T16 ? 2U : 4U;
        if (instance.instance_id == 0U ||
            instance.isa < SR_VECTOR_ISA_A32 || instance.isa > SR_VECTOR_ISA_T32 ||
            instance.encoding_size != expected_size || instance.vector_count == 0U ||
            instance.guest_pc % (instance.isa == SR_VECTOR_ISA_A32 ? 4U : 2U) != 0U ||
            !valid_memory_vector_profile(instance) ||
            vector_count > kMaximumVectors - instance.vector_count) {
            release_guest_ranges(reservations);
            release_trampolines(&trampolines);
            return emit_failure(SR_ORACLE_INPUT_INVALID, instance.instance_id, started) ? 0 : 74;
        }
        vector_count += instance.vector_count;
        instance_ids.push_back(instance.instance_id);
    }
    std::sort(instance_ids.begin(), instance_ids.end());
    if (std::adjacent_find(instance_ids.begin(), instance_ids.end()) != instance_ids.end()) {
        release_guest_ranges(reservations);
        release_trampolines(&trampolines);
        return emit_failure(SR_ORACLE_INPUT_INVALID, 0U, started) ? 0 : 74;
    }

    std::vector<MappedPage> mapped_pages;
    if (!map_input_pages(input, pages, header.page_count, header.data_offset, &mapped_pages)) {
        release_guest_ranges(reservations);
        release_trampolines(&trampolines);
        return emit_failure(SR_ORACLE_MAPPING_FAILED, 0U, started) ? 0 : 74;
    }
    std::array<struct sigaction, 5> previous{};
    stack_t previous_stack{};
    void* signal_mapping = MAP_FAILED;
    if (!install_signal_capture(&previous, &previous_stack, &signal_mapping)) {
        if (signal_mapping != MAP_FAILED) munmap(signal_mapping, kSignalStackBytes);
        release_guest_ranges(reservations);
        release_trampolines(&trampolines);
        return emit_failure(SR_ORACLE_SIGNAL_SETUP_FAILED, 0U, started) ? 0 : 74;
    }

    std::vector<sr_oracle_instance_result_v1> results;
    std::vector<sr_oracle_observation_record_v1> observations;
    std::vector<sr_exec_memory_change_v1> memory_changes;
    results.reserve(header.instance_count);
    if ((header.flags & SR_ORACLE_FLAG_FULL_OBSERVATIONS) != 0U) {
        observations.reserve(static_cast<size_t>(vector_count));
    }
    uint32_t vector_runs = 0U;
    uint32_t failure_status = SR_ORACLE_OK;
    uint32_t failure_instance = 0U;
    uint32_t failure_detail = 0U;
    for (uint32_t instance_index = 0; instance_index < header.instance_count; ++instance_index) {
        const sr_oracle_instance_v1& instance = instances[instance_index];
        uint32_t entry = 0U;
        uint32_t exclusive_entry = 0U;
        uint32_t fallthrough = 0U;
        if (!prepare_instance_pages(instance, landings, header.landing_count,
                                    &mapped_pages, &entry, &exclusive_entry, &fallthrough)) {
            failure_status = SR_ORACLE_INPUT_INVALID;
            failure_instance = instance.instance_id;
            break;
        }
        /* Applying a new instance changes instruction and landing bytes in
           the immutable baseline.  Activate every page once here.  Individual
           vectors then refresh only writable pages; RX pages cannot be
           changed by guest execution and need neither remapping nor scanning
           between deterministic paired captures. */
        if (!restore_instance_pages(&mapped_pages)) {
            failure_status = SR_ORACLE_MAPPING_FAILED;
            failure_instance = instance.instance_id;
            break;
        }
        sr_oracle_instance_result_v1 instance_result{};
        instance_result.instance_id = instance.instance_id;
        instance_result.status = SR_ORACLE_OK;
        instance_result.observation_offset = static_cast<uint32_t>(observations.size());
        instance_result.memory_change_offset = static_cast<uint32_t>(memory_changes.size());
        ArmportSha256 digest;
        armport_sha256_init(&digest);
        bool instance_valid = true;
        for (uint32_t vector_index = 0; vector_index < instance.vector_count; ++vector_index) {
            sr_vector_instance_v1 vector_instance{};
            vector_instance.isa = instance.isa;
            vector_instance.encoding_size = instance.encoding_size;
            memcpy(vector_instance.encoding, instance.encoding, sizeof(vector_instance.encoding));
            vector_instance.it_condition = instance.it_condition;
            sr_exec_state_v1 state{};
            if (sr_generate_vector_v1(&vector_instance, instance.vector_seed,
                                      vector_index, &state) != 0) {
                instance_valid = false;
                break;
            }
            if (is_control_vector_profile(instance)) {
                const uint32_t register_b = instance.reserved1 & UINT32_C(0xff);
                if (sr_apply_control_vector_profile_v1(
                        instance.reserved0[0], instance.reserved0[1],
                        register_b == UINT32_C(0xff) ? UINT32_MAX : register_b,
                        instance.reserved1 >> 8U & UINT32_C(0xff),
                        vector_index, &state) != 0) {
                    instance_valid = false;
                    break;
                }
            } else if (instance.reserved0[0] != 0U &&
                sr_apply_memory_vector_profile_v1(
                    instance.reserved0[0] & UINT8_C(0x7f),
                    (instance.reserved0[0] & UINT8_C(0x7f)) == 3U
                        ? UINT32_MAX : instance.reserved0[1],
                    (instance.reserved1 & UINT32_C(0xff)) == UINT32_C(0xff)
                        ? UINT32_MAX : instance.reserved1 & UINT32_C(0xff),
                    instance.reserved1 >> 16U,
                    instance.reserved1 >> 8U & UINT32_C(0xff),
                    vector_index, &state) != 0) {
                instance_valid = false;
                break;
            }
            const OracleRun trampoline = instance.isa == SR_VECTOR_ISA_A32
                ? trampolines.arm : trampolines.thumb;
            CapturedVector captured;
            if (!execute_complete_vector(
                    instance, state, vector_index, entry, exclusive_entry,
                    fallthrough, trampoline, landings, header.landing_count,
                    &mapped_pages, &captured)) {
                failure_status = SR_ORACLE_INTERNAL_ERROR;
                failure_instance = instance.instance_id;
                instance_valid = false;
                break;
            }
            ++vector_runs;
            CapturedVector repeated;
            if (!execute_complete_vector(
                    instance, state, vector_index, entry, exclusive_entry,
                    fallthrough, trampoline, landings, header.landing_count,
                    &mapped_pages, &repeated)) {
                failure_status = SR_ORACLE_INTERNAL_ERROR;
                failure_instance = instance.instance_id;
                instance_valid = false;
                break;
            }
            ++vector_runs;
            if (!captured_equal(captured, repeated)) {
                failure_status = SR_ORACLE_NONDETERMINISTIC;
                failure_instance = instance.instance_id;
                /* Failure-only diagnostic: low 20 bits hold the one-based
                   vector index and the upper bits classify differing fields.
                   Neither complete capture is published as reusable evidence. */
                const uint32_t difference = captured_difference_mask(captured, repeated);
                failure_detail = (difference << kFailureVectorBits) |
                    ((vector_index + 1U) & kFailureVectorMask);
                instance_valid = false;
                break;
            }
            sr_oracle_observation_record_v1 record{};
            record.instance_id = instance.instance_id;
            record.vector_index = vector_index;
            record.observation = captured.observation;
            digest_vector(&digest, record, captured.changes);
            if ((header.flags & SR_ORACLE_FLAG_FULL_OBSERVATIONS) != 0U) {
                record.observation.memory_change_offset = static_cast<uint32_t>(memory_changes.size());
                record.observation.memory_change_count = static_cast<uint32_t>(captured.changes.size());
                observations.push_back(record);
                memory_changes.insert(memory_changes.end(), captured.changes.begin(), captured.changes.end());
                if (!output_fits(header.max_output_bytes, header.instance_count,
                                 observations.size(), memory_changes.size())) {
                    failure_status = SR_ORACLE_OUTPUT_LIMIT;
                    failure_instance = instance.instance_id;
                    instance_valid = false;
                    break;
                }
            }
            ++instance_result.observation_count;
            if ((header.flags & SR_ORACLE_FLAG_FULL_OBSERVATIONS) != 0U) {
                instance_result.memory_change_count += static_cast<uint32_t>(captured.changes.size());
            }
        }
        if (!instance_valid) {
            if (failure_status == SR_ORACLE_OK) {
                failure_status = SR_ORACLE_INTERNAL_ERROR;
                failure_instance = instance.instance_id;
            }
            break;
        }
        armport_sha256_finish(&digest, instance_result.observation_digest);
        results.push_back(instance_result);
    }

    restore_signal_capture(previous, previous_stack, signal_mapping);
    release_trampolines(&trampolines);
    release_guest_ranges(reservations);
    if (failure_status != SR_ORACLE_OK) {
        return emit_failure(failure_status, failure_instance, started,
                            failure_detail) ? 0 : 74;
    }
    if (!output_fits(header.max_output_bytes, results.size(), observations.size(),
                     memory_changes.size())) {
        return emit_failure(SR_ORACLE_OUTPUT_LIMIT, 0U, started) ? 0 : 74;
    }
    timespec ended{};
    clock_gettime(CLOCK_MONOTONIC, &ended);
    sr_oracle_output_header_v1 output{};
    output.magic = SR_ORACLE_OUTPUT_MAGIC;
    output.abi_version = SR_ORACLE_ABI_VERSION;
    output.header_size = sizeof(output);
    output.status = SR_ORACLE_OK;
    output.instance_count = static_cast<uint32_t>(results.size());
    output.observation_count = static_cast<uint32_t>(observations.size());
    output.memory_change_count = static_cast<uint32_t>(memory_changes.size());
    output.vector_runs = vector_runs;
    output.instance_results_offset = sizeof(output);
    output.observations_offset = output.instance_results_offset +
        static_cast<uint32_t>(results.size() * sizeof(results[0]));
    output.memory_changes_offset = output.observations_offset +
        static_cast<uint32_t>(observations.size() * sizeof(observations[0]));
    output.total_size = output.memory_changes_offset +
        static_cast<uint32_t>(memory_changes.size() * sizeof(memory_changes[0]));
    output.elapsed_nanoseconds = elapsed_nanoseconds(started, ended);
    const bool written = write_all(STDOUT_FILENO, &output, sizeof(output)) &&
        (results.empty() || write_all(STDOUT_FILENO, results.data(), results.size() * sizeof(results[0]))) &&
        (observations.empty() || write_all(STDOUT_FILENO, observations.data(), observations.size() * sizeof(observations[0]))) &&
        (memory_changes.empty() || write_all(STDOUT_FILENO, memory_changes.data(),
                                             memory_changes.size() * sizeof(memory_changes[0])));
    return written ? 0 : 74;
}
