#include "function_batch_abi.h"
#include "function_svc_intercept.h"
#include "function_memory_guards.h"
#include "instance_oracle_trampoline_bytes.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/user.h>
#include <time.h>
#include <unordered_map>
#include <utility>
#include <unistd.h>
#include <vector>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#if !defined(__arm__) || __SIZEOF_POINTER__ != 4 || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error "the SR function oracle must be built for little-endian 32-bit ARM"
#endif

namespace {
constexpr size_t kMaximumInputBytes = 128U * 1024U * 1024U;
constexpr size_t kMaximumOutputBytes = 64U * 1024U * 1024U;
constexpr uint32_t kMaximumPages = 32768U;
constexpr uint32_t kMaximumIntercepts = 65536U;
constexpr uint32_t kMaximumVectors = 4096U;
constexpr uint32_t kMaximumEventsPerVector = 32768U;
constexpr size_t kSignalStackBytes = 64U * 1024U;
constexpr uint32_t kVfpMagic = UINT32_C(0x56465001);
constexpr uint32_t kArmUdf = UINT32_C(0xe7f000f0);
constexpr uint16_t kThumbUdf = UINT16_C(0xde00);
constexpr uint32_t kDualUdf = UINT32_C(0xe7f0def0);
constexpr uint32_t kCpsrThumb = UINT32_C(0x20);

struct RangeSegment { uintptr_t start; uintptr_t end; };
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
static_assert(sizeof(OracleLaunch) == 328U, "function launch ABI drift");

struct ArmVfpSignalFrame {
    uint32_t magic;
    uint32_t size;
    user_vfp state;
    user_vfp_exc exception;
};

struct MappedPage {
    const sr_function_page_v1* record;
    uint8_t* address;
    std::vector<uint8_t> baseline;
    std::vector<uint8_t> shadow;
    bool generated;
    bool dirty;
    bool initialized;
    bool modified;
};

struct PageReservations {
    std::vector<std::pair<void*, size_t>> mappings;

    ~PageReservations() {
        for (const auto& item : mappings) munmap(item.first, item.second);
    }
};

enum class PageReservationResult { kReady, kInvalid, kBusy };

using OracleRun = void (*)(const void*);
struct OracleTrampoline {
    void* mapping = MAP_FAILED;
    size_t mapping_size = 0U;
    OracleRun run = nullptr;
};

struct VectorCapture {
    sr_function_result_v1 result{};
    std::vector<sr_function_event_v1> events;
    std::vector<sr_exec_memory_change_v1> changes;
};

static sigjmp_buf g_recovery;
static volatile sig_atomic_t g_armed;
static volatile sig_atomic_t g_capture_valid;
static volatile sig_atomic_t g_capture_isa;
static sr_exec_observation_v1 g_observation;
static MappedPage* g_mapped_pages;
static size_t g_mapped_page_count;
static const uint32_t* g_guest_page_index;
static uint32_t* g_dirty_pages;
static size_t g_dirty_page_count;

// A demand-zero 4 MiB address index needs physical storage only for populated
// regions. Slots name whole descriptors, including multi-page descriptors;
// unmapped and guard addresses stay zero. No allocation occurs in a handler.
class PageLookup {
 public:
    bool build(const std::vector<MappedPage>& pages) {
        slots_ = static_cast<uint32_t*>(mmap(nullptr, kIndexBytes, PROT_READ | PROT_WRITE,
                                             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
        if (slots_ == MAP_FAILED) return false;
        dirty_.resize(pages.size());
        for (size_t index = 0U; index < pages.size(); ++index) {
            const auto& page = *pages[index].record;
            const uint64_t end = static_cast<uint64_t>(page.guest_address) + page.size;
            for (uint64_t address = page.guest_address; address < end; address += 4096U) {
                slots_[address >> 12U] = static_cast<uint32_t>(index + 1U);
            }
        }
        g_guest_page_index = slots_;
        g_dirty_pages = dirty_.data();
        g_dirty_page_count = 0U;
        return true;
    }

    ~PageLookup() {
        g_guest_page_index = nullptr;
        g_dirty_pages = nullptr;
        g_dirty_page_count = 0U;
        if (slots_ != MAP_FAILED) munmap(slots_, kIndexBytes);
    }

 private:
    static constexpr size_t kIndexBytes = (size_t(1) << 20U) * sizeof(uint32_t);
    uint32_t* slots_ = static_cast<uint32_t*>(MAP_FAILED);
    std::vector<uint32_t> dirty_;
};

template <typename T>
const T* array_at(const std::vector<uint8_t>& bytes, uint32_t offset, uint32_t count) {
    const uint64_t size = static_cast<uint64_t>(sizeof(T)) * count;
    if (offset > bytes.size() || size > bytes.size() - offset) return nullptr;
    return reinterpret_cast<const T*>(bytes.data() + offset);
}

bool read_all(int descriptor, void* destination, size_t size) {
    auto* output = static_cast<uint8_t*>(destination);
    while (size != 0U) {
        const ssize_t count = read(descriptor, output, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        output += count;
        size -= static_cast<size_t>(count);
    }
    return true;
}

bool write_all(int descriptor, const void* source, size_t size) {
    const auto* input = static_cast<const uint8_t*>(source);
    while (size != 0U) {
        const ssize_t count = write(descriptor, input, size);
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
    if (nanos < 0) { --seconds; nanos += INT64_C(1000000000); }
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

bool range_is_owned(uint32_t address, uint32_t size) {
    if (size == 0U || address > UINT32_MAX - size) return false;
    const uintptr_t end = static_cast<uintptr_t>(address) + size;
    for (const RangeSegment& segment : kRangeSegments) {
        if (address >= segment.start && end <= segment.end) return true;
    }
    return false;
}

bool reserve_kernel_guard(uint64_t start, uint64_t end) {
    std::ifstream maps("/proc/self/maps");
    if (!armport_function::enforce_kernel_guard(start, end, maps,
            [](uint64_t low, uint64_t high) {
                return mprotect(reinterpret_cast<void*>(static_cast<uintptr_t>(low)),
                                static_cast<size_t>(high - low), PROT_NONE) == 0;
            })) return false;
    // A successful mprotect is insufficient evidence if the map cannot be
    // reread or an accessible intersection remains. Never execute on a guess.
    std::ifstream verified("/proc/self/maps");
    return armport_function::enforce_kernel_guard(start, end, verified,
        [](uint64_t, uint64_t) { return false; });
}

PageReservationResult reserve_batch_pages(
    const sr_function_page_v1* pages, uint32_t page_count,
    PageReservations* reservations) {
    if (pages == nullptr || reservations == nullptr) return PageReservationResult::kInvalid;
    const long raw_page_size = sysconf(_SC_PAGESIZE);
    if (raw_page_size <= 0) return PageReservationResult::kInvalid;
    const uint32_t page_size = static_cast<uint32_t>(raw_page_size);
    const bool fixed_noreplace = supports_map_fixed_noreplace();
    uint64_t previous_end = 0U;
    uint64_t span_start = 0U;
    uint64_t span_end = 0U;

    const auto flush = [&]() -> PageReservationResult {
        if (span_end <= span_start) {
            span_start = span_end = 0U;
            return PageReservationResult::kReady;
        }
        const uint64_t kernel_start = armport_function::kKernelRangeStart;
        if (span_end > kernel_start &&
            !reserve_kernel_guard(std::max(span_start, kernel_start), span_end)) {
            return PageReservationResult::kBusy;
        }
        if (span_start >= kernel_start) {
            span_start = span_end = 0U;
            return PageReservationResult::kReady;
        }
        const uint64_t mappable_end = std::min(span_end, kernel_start);
        void* mapping = reserve_exact(
            static_cast<uintptr_t>(span_start),
            static_cast<size_t>(mappable_end - span_start), fixed_noreplace);
        if (mapping == MAP_FAILED) return PageReservationResult::kBusy;
        reservations->mappings.emplace_back(
            mapping, static_cast<size_t>(mappable_end - span_start));
        span_start = span_end = 0U;
        return PageReservationResult::kReady;
    };

    for (uint32_t index = 0U; index < page_count; ++index) {
        const sr_function_page_v1& page = pages[index];
        const bool guard = page.content_offset == SR_FUNCTION_GUARD_CONTENT;
        const uint64_t end = static_cast<uint64_t>(page.guest_address) + page.size;
        if (page.size == 0U || page.guest_address < UINT32_C(0x00010000) ||
            page.guest_address % page_size != 0U || page.size % page_size != 0U ||
            end > UINT64_C(0x100000000) || page.guest_address < previous_end ||
            (guard ? page.permissions != 0U
                   : (page.permissions == 0U ||
                      (page.permissions & ~UINT32_C(7)) != 0U ||
                      !range_is_owned(page.guest_address, page.size)))) {
            return PageReservationResult::kInvalid;
        }
        previous_end = end;
        if (span_end != page.guest_address) {
            const PageReservationResult result = flush();
            if (result != PageReservationResult::kReady) return result;
            span_start = page.guest_address;
        }
        span_end = end;
    }
    return flush();
}

int page_protection(uint32_t permissions) {
    int result = 0;
    if ((permissions & SR_FUNCTION_PAGE_READ) != 0U) result |= PROT_READ;
    if ((permissions & SR_FUNCTION_PAGE_WRITE) != 0U) result |= PROT_WRITE;
    if ((permissions & SR_FUNCTION_PAGE_EXECUTE) != 0U) result |= PROT_EXEC;
    return result;
}

int tracked_page_protection(uint32_t permissions) {
    return page_protection(permissions & ~SR_FUNCTION_PAGE_WRITE);
}

bool admit_tracked_write(int signal_number, const siginfo_t* info) {
    if (signal_number != SIGSEGV || info == nullptr) return false;
    const uintptr_t fault = reinterpret_cast<uintptr_t>(info->si_addr);
    const uint32_t indexed = g_guest_page_index[fault >> 12U];
    if (indexed == 0U || indexed > g_mapped_page_count) return false;
    MappedPage& page = g_mapped_pages[indexed - 1U];
    if ((page.record->permissions & SR_FUNCTION_PAGE_WRITE) == 0U || page.dirty ||
        fault < reinterpret_cast<uintptr_t>(page.address) ||
        fault >= reinterpret_cast<uintptr_t>(page.address) + page.record->size ||
        g_dirty_page_count >= g_mapped_page_count) return false;
    if (mprotect(page.address, page.record->size,
                 page_protection(page.record->permissions)) != 0) return false;
    page.dirty = true;
    page.modified = true;
    g_dirty_pages[g_dirty_page_count++] = indexed - 1U;
    return true;
}

bool map_trampoline(OracleTrampoline* result) {
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0 || static_cast<size_t>(page_size) < SR_ORACLE_TRAMPOLINE_SIZE) return false;
    result->mapping_size = static_cast<size_t>(page_size);
    result->mapping = mmap(nullptr, result->mapping_size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (result->mapping == MAP_FAILED) return false;
    memcpy(result->mapping, SR_ORACLE_TRAMPOLINE_BYTES, SR_ORACLE_TRAMPOLINE_SIZE);
    __builtin___clear_cache(static_cast<char*>(result->mapping),
                            static_cast<char*>(result->mapping) + SR_ORACLE_TRAMPOLINE_SIZE);
    if (mprotect(result->mapping, result->mapping_size, PROT_READ | PROT_EXEC) != 0) return false;
    result->run = reinterpret_cast<OracleRun>(result->mapping);
    return true;
}

void release_trampoline(OracleTrampoline* trampoline) {
    if (trampoline->mapping != MAP_FAILED) {
        munmap(trampoline->mapping, trampoline->mapping_size);
        trampoline->mapping = MAP_FAILED;
    }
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
    if (!g_armed || raw_context == nullptr) _exit(126);
    if (admit_tracked_write(signal_number, info)) return;
    auto* context = static_cast<ucontext_t*>(raw_context);
    const mcontext_t& machine = context->uc_mcontext;
    const uint32_t values[16] = {
        machine.arm_r0, machine.arm_r1, machine.arm_r2, machine.arm_r3,
        machine.arm_r4, machine.arm_r5, machine.arm_r6, machine.arm_r7,
        machine.arm_r8, machine.arm_r9, machine.arm_r10, machine.arm_fp,
        machine.arm_ip, machine.arm_sp, machine.arm_lr, machine.arm_pc,
    };
    memcpy(g_observation.core, values, sizeof(values));
    g_observation.nzcv = machine.arm_cpsr >> 28U & 15U;
    g_observation.q_flag = machine.arm_cpsr >> 27U & 1U;
    g_observation.ge_bits = machine.arm_cpsr >> 16U & 15U;
    const ArmVfpSignalFrame* vfp = find_vfp_frame(context);
    if (vfp != nullptr) {
        g_observation.fpscr = vfp->state.fpscr;
        memcpy(g_observation.vectors, vfp->state.fpregs, sizeof(g_observation.vectors));
    } else {
        g_capture_valid = 0;
    }
    g_observation.outcome = SR_EXEC_OUTCOME_SIGNAL;
    g_observation.signal_number = static_cast<uint32_t>(signal_number);
    g_observation.fault_guest_address = info == nullptr
        ? SR_EXEC_INVALID_GUEST_ADDRESS
        : static_cast<uint32_t>(reinterpret_cast<uintptr_t>(info->si_addr));
    g_observation.guest_pc = machine.arm_pc & ~UINT32_C(1);
    g_capture_isa = (machine.arm_cpsr & kCpsrThumb) != 0U
        ? SR_VECTOR_ISA_T16 : SR_VECTOR_ISA_A32;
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
    if (sigaltstack(&signal_stack, previous_stack) != 0) return false;
    static constexpr std::array<int, 5> signals{{SIGSEGV, SIGBUS, SIGILL, SIGTRAP, SIGFPE}};
    struct sigaction action{};
    action.sa_sigaction = capture_signal;
    action.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
    sigemptyset(&action.sa_mask);
    for (size_t index = 0; index < signals.size(); ++index) {
        if (sigaction(signals[index], &action, &(*previous)[index]) != 0) return false;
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

bool map_pages(const std::vector<uint8_t>& input,
               const sr_function_page_v1* pages, uint32_t page_count,
               uint32_t data_offset, std::vector<MappedPage>* mapped) {
    const long raw_page_size = sysconf(_SC_PAGESIZE);
    if (raw_page_size <= 0) return false;
    const uint32_t page_size = static_cast<uint32_t>(raw_page_size);
    uint64_t previous_end = 0U;
    uint32_t expected_content = data_offset;
    std::unordered_map<uint32_t, uint32_t> content_spans;
    content_spans.reserve(page_count);
    mapped->reserve(page_count);
    for (uint32_t index = 0U; index < page_count; ++index) {
        const sr_function_page_v1& page = pages[index];
        const bool generated = page.content_offset == SR_FUNCTION_GENERATED_CONTENT;
        const bool guard = page.content_offset == SR_FUNCTION_GUARD_CONTENT;
        if (page.guest_address % page_size != 0U || page.size % page_size != 0U ||
            (guard ? (page.permissions != 0U ||
                 page.guest_address < UINT32_C(0x00010000))
             : (!range_is_owned(page.guest_address, page.size) || page.permissions == 0U)) ||
            (page.permissions & ~UINT32_C(7)) != 0U ||
            static_cast<uint64_t>(page.guest_address) < previous_end ||
            (!generated && (page.content_offset < data_offset ||
                page.content_offset > input.size() ||
                page.size > input.size() - page.content_offset) && !guard)) {
            return false;
        }
        previous_end = static_cast<uint64_t>(page.guest_address) + page.size;
        if (guard) continue;
        if (!generated) {
            const auto previous = content_spans.find(page.content_offset);
            if (previous == content_spans.end()) {
                if (page.content_offset != expected_content) return false;
                content_spans.emplace(page.content_offset, page.size);
                expected_content += page.size;
            } else if (previous->second != page.size) {
                return false;
            }
        }
        uint8_t* address = reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(page.guest_address));
        if (mprotect(address, page.size, PROT_READ | PROT_WRITE) != 0) return false;
        const bool writable = (page.permissions & SR_FUNCTION_PAGE_WRITE) != 0U;
        MappedPage item{&page, address, std::vector<uint8_t>(page.size),
                        std::vector<uint8_t>(writable ? page.size : 0U),
                        generated, false, false, false};
        if (!generated) {
            memcpy(item.baseline.data(), input.data() + page.content_offset, page.size);
        }
        mapped->push_back(std::move(item));
    }
    return expected_content == input.size();
}

MappedPage* containing_page(std::vector<MappedPage>* pages, uint32_t address,
                            uint32_t size, uint32_t permissions) {
    const uint32_t indexed = g_guest_page_index[address >> 12U];
    if (indexed == 0U || indexed > pages->size()) return nullptr;
    MappedPage& page = (*pages)[indexed - 1U];
    if ((page.record->permissions & permissions) == permissions &&
        address >= page.record->guest_address &&
        static_cast<uint64_t>(address) + size <=
            static_cast<uint64_t>(page.record->guest_address) + page.record->size) return &page;
    return nullptr;
}

bool patch_baseline(std::vector<MappedPage>* pages, uint32_t address,
                    const void* source, uint32_t size) {
    MappedPage* page = containing_page(pages, address, size, SR_FUNCTION_PAGE_EXECUTE);
    if (page == nullptr || page->generated) return false;
    memcpy(page->baseline.data() + address - page->record->guest_address, source, size);
    return true;
}

bool prepare_intercepts(const sr_function_input_header_v1& header,
                        const sr_function_intercept_v1* intercepts,
                        std::vector<MappedPage>* pages,
                        std::vector<uint8_t>* svc_conditions) {
    svc_conditions->assign(header.intercept_count, 14U);
    uint64_t previous_key = 0U;
    uint32_t sentinel_count = 0U;
    for (uint32_t index = 0U; index < header.intercept_count; ++index) {
        const sr_function_intercept_v1& item = intercepts[index];
        const uint32_t address = item.guest_address & ~UINT32_C(1);
        if (item.isa < SR_VECTOR_ISA_A32 || item.isa > SR_VECTOR_ISA_T16 ||
            item.kind < SR_FUNCTION_INTERCEPT_FUNCTION ||
            item.kind > SR_FUNCTION_INTERCEPT_IMPORT_NORETURN ||
            address % (item.isa == SR_VECTOR_ISA_A32 ? 4U : 2U) != 0U) return false;
        const uint64_t key = static_cast<uint64_t>(address) << 32U | item.isa;
        if (index != 0U && key <= previous_key) return false;
        previous_key = key;
        if (item.kind == SR_FUNCTION_INTERCEPT_SENTINEL) {
            ++sentinel_count;
            if (address != (header.return_sentinel & ~UINT32_C(1)) || address % 4U != 0U ||
                !patch_baseline(pages, address, &kDualUdf, sizeof(kDualUdf))) return false;
        } else if (item.kind == SR_FUNCTION_INTERCEPT_SVC) {
            const uint32_t size = item.isa == SR_VECTOR_ISA_A32 ? 4U : 2U;
            MappedPage* page = containing_page(pages, address, size, SR_FUNCTION_PAGE_EXECUTE);
            if (page == nullptr || page->generated || item.target != address) return false;
            uint32_t original = 0U, trap = 0U, condition = 0U;
            uint8_t* site = page->baseline.data() + address - page->record->guest_address;
            memcpy(&original, site, size);
            if (!sr_function_svc_trap_v1(original, item.isa, &trap, &condition)) return false;
            (*svc_conditions)[index] = static_cast<uint8_t>(condition);
            memcpy(site, &trap, size);
        } else if (item.isa == SR_VECTOR_ISA_A32) {
            if (!patch_baseline(pages, address, &kArmUdf, sizeof(kArmUdf))) return false;
        } else if (!patch_baseline(pages, address, &kThumbUdf, sizeof(kThumbUdf))) {
            return false;
        }
    }
    return sentinel_count == 1U;
}

bool generated_range_valid(const sr_function_input_header_v1& header,
                           const std::vector<MappedPage>& pages) {
    uint64_t stack_bytes = 0U;
    uint64_t heap_bytes = 0U;
    for (const MappedPage& page : pages) {
        if (!page.generated) continue;
        const uint32_t low = page.record->guest_address;
        const uint32_t high = low + page.record->size;
        if (low >= header.stack_low && high <= header.stack_high) stack_bytes += page.record->size;
        else if (low >= header.heap_low && high <= header.heap_high) heap_bytes += page.record->size;
        else return false;
    }
    return stack_bytes == header.stack_high - header.stack_low &&
        heap_bytes == header.heap_high - header.heap_low;
}

bool restore_vector_pages(const sr_function_input_header_v1& header,
                          uint64_t vector_index, uint32_t initial_sp, std::vector<MappedPage>* pages) {
    g_dirty_page_count = 0U;
    for (MappedPage& page : *pages) {
        // Read-only/static pages retain the patched baseline and protection.
        // Generated input and every page that admitted a write are reset.
        if (page.initialized && !page.generated && !page.modified) continue;
        if (mprotect(page.address, page.record->size, PROT_READ | PROT_WRITE) != 0) return false;
        if (page.generated && sr_fill_function_memory_profile_v1(
                header.flags, header.vector_seed, vector_index, page.record->guest_address,
                page.baseline.data(), page.record->size,
                header.heap_low, header.heap_high) != 0) return false;
        if (page.generated && sr_bound_function_stack_arguments_v1(
                header.flags,vector_index,initial_sp,page.record->guest_address,
                page.baseline.data(),page.record->size) != 0) return false;
        memcpy(page.address, page.baseline.data(), page.record->size);
        if ((page.record->permissions & SR_FUNCTION_PAGE_WRITE) != 0U) {
            memcpy(page.shadow.data(), page.baseline.data(), page.record->size);
        }
        page.dirty = false;
        if ((page.record->permissions & SR_FUNCTION_PAGE_EXECUTE) != 0U) {
            __builtin___clear_cache(reinterpret_cast<char*>(page.address),
                                    reinterpret_cast<char*>(page.address + page.record->size));
        }
        if (mprotect(page.address, page.record->size,
                     tracked_page_protection(page.record->permissions)) != 0) return false;
        page.initialized = true;
        page.modified = false;
    }
    return true;
}

bool capture_changes(std::vector<MappedPage>* pages,
                     std::vector<sr_exec_memory_change_v1>* changes) {
    // Signal handlers append once per dirty descriptor. Sort outside the
    // handler to preserve ascending guest-address/event serialization exactly.
    std::sort(g_dirty_pages, g_dirty_pages + g_dirty_page_count);
    for (size_t index = 0U; index < g_dirty_page_count; ++index) {
        MappedPage& page = (*pages)[g_dirty_pages[index]];
        if ((page.record->permissions & SR_FUNCTION_PAGE_WRITE) == 0U || !page.dirty) continue;
        const bool add_read =
            (page.record->permissions & SR_FUNCTION_PAGE_READ) == 0U;
        if (add_read &&
            mprotect(page.address, page.record->size, PROT_READ | PROT_WRITE) != 0) {
            return false;
        }
        if (memcmp(page.address, page.shadow.data(), page.record->size) != 0) {
            for (uint32_t block = 0U; block < page.record->size; block += 64U) {
                const uint32_t end = block + std::min(64U, page.record->size - block);
                if (memcmp(page.address + block, page.shadow.data() + block, end - block) == 0) continue;
                for (uint32_t offset = block; offset < end; ++offset) {
                    if (page.address[offset] == page.shadow[offset]) continue;
                    sr_exec_memory_change_v1 change{};
                    change.guest_address = page.record->guest_address + offset;
                    change.value = page.address[offset];
                    changes->push_back(change);
                    page.shadow[offset] = page.address[offset];
                }
            }
        }
        page.dirty = false;
        if (mprotect(page.address, page.record->size,
                     tracked_page_protection(page.record->permissions)) != 0) return false;
    }
    g_dirty_page_count = 0U;
    return true;
}

bool read_guest_bytes(std::vector<MappedPage>* pages, uint32_t address,
                      uint8_t* output, uint32_t size) {
    uint32_t copied = 0U;
    while (copied != size) {
        MappedPage* page = containing_page(pages, address + copied, 1U, SR_FUNCTION_PAGE_READ);
        if (page == nullptr) return false;
        const uint32_t offset = address + copied - page->record->guest_address;
        const uint32_t available = std::min(size - copied, page->record->size - offset);
        memcpy(output + copied, page->address + offset, available);
        copied += available;
    }
    return true;
}

const sr_function_intercept_v1* find_intercept(
    const sr_function_intercept_v1* values, uint32_t count, uint32_t pc, uint32_t isa) {
    uint32_t low = 0U;
    uint32_t high = count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2U;
        const uint32_t address = values[middle].guest_address & ~UINT32_C(1);
        if (address < pc || (address == pc && values[middle].isa < isa)) low = middle + 1U;
        else high = middle;
    }
    if (low < count && (values[low].guest_address & ~UINT32_C(1)) == pc &&
        values[low].isa == isa) return &values[low];
    /* The dual sentinel is keyed as A32 but is admitted in either state. */
    for (uint32_t index = low; index < count &&
         (values[index].guest_address & ~UINT32_C(1)) == pc; ++index) {
        if (values[index].kind == SR_FUNCTION_INTERCEPT_SENTINEL) return &values[index];
    }
    if (low != 0U && (values[low - 1U].guest_address & ~UINT32_C(1)) == pc &&
        values[low - 1U].kind == SR_FUNCTION_INTERCEPT_SENTINEL) return &values[low - 1U];
    return nullptr;
}

bool known_call_return(const uint32_t* values, uint32_t count, uint32_t address) {
    return std::binary_search(values, values + count, address);
}

void observation_to_state(const sr_exec_observation_v1& observation,
                          sr_exec_state_v1* state) {
    memset(state, 0, sizeof(*state));
    memcpy(state->core, observation.core, sizeof(state->core));
    state->nzcv = observation.nzcv;
    state->fpscr = observation.fpscr;
    state->q_flag = observation.q_flag;
    state->ge_bits = observation.ge_bits;
    memcpy(state->vectors, observation.vectors, sizeof(state->vectors));
}

void state_to_launch(const sr_exec_state_v1& state, uint32_t pc, OracleLaunch* launch) {
    memset(launch, 0, sizeof(*launch));
    memcpy(launch->core_and_pc, state.core, sizeof(state.core));
    launch->core_and_pc[15] = pc;
    launch->cpsr_flags = (state.nzcv & 15U) << 28U |
        (state.q_flag & 1U) << 27U | (state.ge_bits & 15U) << 16U;
    launch->fpscr = state.fpscr;
    memcpy(launch->vectors, state.vectors, sizeof(launch->vectors));
}

bool output_fits(uint32_t maximum, size_t results, size_t events, size_t changes) {
    const uint64_t size = sizeof(sr_function_output_header_v1) +
        results * sizeof(sr_function_result_v1) + events * sizeof(sr_function_event_v1) +
        changes * sizeof(sr_exec_memory_change_v1);
    return size <= maximum && size <= kMaximumOutputBytes && size <= UINT32_MAX;
}

VectorCapture execute_vector(const sr_function_input_header_v1& header,
                             const sr_function_intercept_v1* intercepts,
                             const std::vector<uint8_t>& svc_conditions,
                             const uint32_t* call_returns,
                             OracleRun trampoline,
                             std::vector<MappedPage>* pages,
                             uint64_t vector_index,
                             bool* valid) {
    VectorCapture capture;
    capture.result.vector_index = vector_index;
    capture.result.status = SR_FUNCTION_OK;
    sr_exec_state_v1 state{};
    if (sr_generate_function_vector_profile_v1(
            header.flags, header.function_entry, header.vector_seed, vector_index,
            header.stack_low, header.stack_high, header.heap_low, header.heap_high,
            header.return_sentinel, &state) != 0) {
        *valid = false;
        return capture;
    }
    if (!restore_vector_pages(header, vector_index,state.core[13], pages)) {
        *valid = false;
        return capture;
    }
    uint32_t resume = header.function_entry;
    for (;;) {
        const uint32_t event_index = static_cast<uint32_t>(capture.events.size());
        if (event_index > header.max_events_per_vector) {
            capture.result.status = SR_FUNCTION_EVENT_LIMIT;
            return capture;
        }
        OracleLaunch launch{};
        state_to_launch(state, resume, &launch);
        memset(&g_observation, 0, sizeof(g_observation));
        g_observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
        g_capture_valid = 1;
        if (sigsetjmp(g_recovery, 1) == 0) {
            g_armed = 1;
            trampoline(&launch);
            g_armed = 0;
            *valid = false;
            return capture;
        }
        if (!g_capture_valid) {
            *valid = false;
            return capture;
        }
        const uint32_t isa = static_cast<uint32_t>(g_capture_isa);
        const sr_function_intercept_v1* intercept = g_observation.signal_number == SIGILL
            ? find_intercept(intercepts, header.intercept_count,
                             g_observation.guest_pc, isa) : nullptr;
        if (intercept == nullptr) {
            capture.result.final_memory_change_offset =
                static_cast<uint32_t>(capture.changes.size());
            const size_t before = capture.changes.size();
            if (!capture_changes(pages, &capture.changes)) { *valid = false; return capture; }
            g_observation.memory_change_offset = static_cast<uint32_t>(before);
            g_observation.memory_change_count =
                static_cast<uint32_t>(capture.changes.size() - before);
            capture.result.final_observation = g_observation;
            return capture;
        }
        if (intercept->kind == SR_FUNCTION_INTERCEPT_SVC &&
            !sr_function_condition_passes_v1(
                svc_conditions[static_cast<size_t>(intercept - intercepts)], g_observation.nzcv)) {
            /* A predicate-false SVC has no architectural effect. Preserve
             * registers/flags/memory and the event/random index; dirty-memory
             * snapshots remain deferred to the next genuine event/fault. */
            observation_to_state(g_observation, &state);
            resume = g_observation.guest_pc + 4U;
            continue;
        }
        if (event_index == header.max_events_per_vector) {
            capture.result.status = SR_FUNCTION_EVENT_LIMIT;
            return capture;
        }
        sr_function_event_v1 event{};
        event.vector_index = vector_index;
        event.event_index = event_index;
        event.target = intercept->target;
        memcpy(event.arguments, g_observation.core, sizeof(event.arguments));
        event.sp = g_observation.core[13];
        event.nzcv = g_observation.nzcv;
        if (!read_guest_bytes(pages, event.sp, event.stack, sizeof(event.stack))) {
            *valid = false;
            return capture;
        }
        event.memory_change_offset = static_cast<uint32_t>(capture.changes.size());
        if (!capture_changes(pages, &capture.changes)) { *valid = false; return capture; }
        event.memory_change_count = static_cast<uint32_t>(capture.changes.size()) -
            event.memory_change_offset;
        const uint32_t link = g_observation.core[14];
        if (intercept->kind == SR_FUNCTION_INTERCEPT_SENTINEL) {
            event.kind = SR_FUNCTION_EVENT_RETURN;
            event.resume_address = 0U;
            capture.events.push_back(event);
            g_observation.outcome = SR_EXEC_OUTCOME_RETURN;
            g_observation.signal_number = 0U;
            g_observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
            g_observation.memory_change_offset = event.memory_change_offset;
            g_observation.memory_change_count = event.memory_change_count;
            capture.result.final_memory_change_offset = event.memory_change_offset;
            capture.result.final_observation = g_observation;
            return capture;
        }
        if (intercept->kind == SR_FUNCTION_INTERCEPT_SVC) {
            event.kind = SR_FUNCTION_EVENT_SVC;
            const uint32_t size = intercept->isa == SR_VECTOR_ISA_A32 ? 4U : 2U;
            event.resume_address = (g_observation.guest_pc + size) |
                (intercept->isa == SR_VECTOR_ISA_A32 ? 0U : 1U);
        } else if (intercept->kind == SR_FUNCTION_INTERCEPT_IMPORT ||
                   intercept->kind == SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) {
            event.kind = SR_FUNCTION_EVENT_IMPORT;
            if (link != header.return_sentinel &&
                !known_call_return(call_returns, header.call_return_count, link)) {
                *valid = false;
                return capture;
            }
            event.resume_address = link;
        } else {
            if (link == header.return_sentinel) {
                event.kind = SR_FUNCTION_EVENT_TAIL_CALL;
            } else if (known_call_return(call_returns, header.call_return_count, link)) {
                event.kind = SR_FUNCTION_EVENT_CALL;
            } else {
                *valid = false;
                return capture;
            }
            event.resume_address = link;
        }
        capture.events.push_back(event);
        if (intercept->kind == SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN ||
            intercept->kind == SR_FUNCTION_INTERCEPT_IMPORT_NORETURN) {
            capture.events.back().resume_address = 0U;
            g_observation.outcome = SR_EXEC_OUTCOME_CALL;
            g_observation.signal_number = 0U;
            g_observation.trap_code = 0U;
            g_observation.fault_guest_address = SR_EXEC_INVALID_GUEST_ADDRESS;
            g_observation.memory_change_offset = event.memory_change_offset;
            g_observation.memory_change_count = event.memory_change_count;
            capture.result.final_memory_change_offset = event.memory_change_offset;
            capture.result.final_observation = g_observation;
            return capture;
        }
        observation_to_state(g_observation, &state);
        if (sr_apply_abstract_callee_v1(
                header.vector_seed, vector_index, event_index,
                event.kind, event.target, &state) != 0) {
            *valid = false;
            return capture;
        }
        resume = event.resume_address;
    }
}

bool emit_failure(uint32_t status, uint64_t vector_index, const timespec& begin) {
    timespec end{};
    clock_gettime(CLOCK_MONOTONIC, &end);
    sr_function_output_header_v1 output{};
    output.magic = SR_FUNCTION_OUTPUT_MAGIC;
    output.abi_version = SR_FUNCTION_ABI_VERSION;
    output.header_size = sizeof(output);
    output.total_size = sizeof(output);
    output.status = status;
    output.results_offset = sizeof(output);
    output.events_offset = sizeof(output);
    output.memory_changes_offset = sizeof(output);
    output.failure_vector_index_low = static_cast<uint32_t>(vector_index);
    output.failure_vector_index_high = static_cast<uint32_t>(vector_index >> 32U);
    output.elapsed_nanoseconds = elapsed_nanoseconds(begin, end);
    return write_all(STDOUT_FILENO, &output, sizeof(output));
}
}  // namespace

int main() {
    timespec started{};
    clock_gettime(CLOCK_MONOTONIC, &started);
    sr_function_input_header_v1 header{};
    if (!read_all(STDIN_FILENO, &header, sizeof(header)) ||
        header.magic != SR_FUNCTION_INPUT_MAGIC ||
        header.abi_version != SR_FUNCTION_ABI_VERSION ||
        header.header_size != sizeof(header) ||
        header.total_size < sizeof(header) || header.total_size > kMaximumInputBytes ||
        (header.flags != 0U && header.flags != SR_FUNCTION_INPUT_BOUNDED_OBJECT &&
         header.flags != SR_FUNCTION_INPUT_BOUNDED_ARGUMENTS) ||
        header.vector_generator_version != SR_FUNCTION_VECTOR_GENERATOR_VERSION ||
        header.execution_semantics_version != SR_FUNCTION_EXECUTION_SEMANTICS_VERSION ||
        header.function_id == 0U || header.function_low >= header.function_high ||
        (header.function_entry & ~UINT32_C(1)) < header.function_low ||
        (header.function_entry & ~UINT32_C(1)) >= header.function_high ||
        header.vector_count == 0U || header.vector_count > kMaximumVectors ||
        header.page_count == 0U || header.page_count > kMaximumPages ||
        header.intercept_count == 0U || header.intercept_count > kMaximumIntercepts ||
        header.max_events_per_vector == 0U ||
        header.max_events_per_vector > kMaximumEventsPerVector ||
        header.max_output_bytes < sizeof(sr_function_output_header_v1) ||
        header.max_output_bytes > kMaximumOutputBytes ||
        header.reserved[0] != 0U || header.reserved[1] != 0U ||
        header.first_vector_index > UINT64_MAX - (header.vector_count - 1U)) {
        return emit_failure(SR_FUNCTION_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    std::vector<uint8_t> input(header.total_size);
    memcpy(input.data(), &header, sizeof(header));
    if (!read_all(STDIN_FILENO, input.data() + sizeof(header), input.size() - sizeof(header))) {
        return emit_failure(SR_FUNCTION_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    uint8_t trailing = 0U;
    ssize_t trailing_count;
    do { trailing_count = read(STDIN_FILENO, &trailing, 1U); }
    while (trailing_count < 0 && errno == EINTR);
    const uint64_t expected_intercepts = sizeof(header) +
        static_cast<uint64_t>(header.page_count) * sizeof(sr_function_page_v1);
    const uint64_t expected_returns = expected_intercepts +
        static_cast<uint64_t>(header.intercept_count) * sizeof(sr_function_intercept_v1);
    const uint64_t expected_data = expected_returns +
        static_cast<uint64_t>(header.call_return_count) * sizeof(uint32_t);
    if (trailing_count != 0 || header.pages_offset != sizeof(header) ||
        header.intercepts_offset != expected_intercepts ||
        header.call_returns_offset != expected_returns ||
        header.data_offset != expected_data || expected_data > input.size()) {
        return emit_failure(SR_FUNCTION_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    const auto* pages = array_at<sr_function_page_v1>(input, header.pages_offset, header.page_count);
    const auto* intercepts = array_at<sr_function_intercept_v1>(
        input, header.intercepts_offset, header.intercept_count);
    const auto* call_returns = array_at<uint32_t>(
        input, header.call_returns_offset, header.call_return_count);
    if (pages == nullptr || intercepts == nullptr || call_returns == nullptr ||
        !std::is_sorted(call_returns, call_returns + header.call_return_count) ||
        std::adjacent_find(call_returns, call_returns + header.call_return_count) !=
            call_returns + header.call_return_count) {
        return emit_failure(SR_FUNCTION_INPUT_INVALID, 0U, started) ? 0 : 74;
    }
    PageReservations page_reservations;
    const PageReservationResult reservation_result = reserve_batch_pages(
        pages, header.page_count, &page_reservations);
    if (reservation_result != PageReservationResult::kReady) {
        const uint32_t status = reservation_result == PageReservationResult::kBusy
            ? SR_FUNCTION_ADDRESS_BUSY : SR_FUNCTION_INPUT_INVALID;
        return emit_failure(status, 0U, started) ? 0 : 74;
    }
    std::vector<MappedPage> mapped;
    std::vector<uint8_t> svc_conditions;
    PageLookup page_lookup;
    if (!map_pages(input, pages, header.page_count, header.data_offset, &mapped) ||
        !generated_range_valid(header, mapped) ||
        !page_lookup.build(mapped) ||
        !prepare_intercepts(header, intercepts, &mapped, &svc_conditions)) {
        return emit_failure(SR_FUNCTION_MAPPING_FAILED, 0U, started) ? 0 : 74;
    }
    OracleTrampoline trampoline;
    if (!map_trampoline(&trampoline)) {
        return emit_failure(SR_FUNCTION_MAPPING_FAILED, 0U, started) ? 0 : 74;
    }
    std::array<struct sigaction, 5> previous{};
    stack_t previous_stack{};
    void* signal_mapping = MAP_FAILED;
    if (!install_signal_capture(&previous, &previous_stack, &signal_mapping)) {
        release_trampoline(&trampoline);
        return emit_failure(SR_FUNCTION_SIGNAL_SETUP_FAILED, 0U, started) ? 0 : 74;
    }
    std::vector<sr_function_result_v1> results;
    std::vector<sr_function_event_v1> events;
    std::vector<sr_exec_memory_change_v1> changes;
    results.reserve(header.vector_count);
    uint32_t failure_status = SR_FUNCTION_OK;
    uint64_t failure_vector = 0U;
    g_mapped_pages = mapped.data();
    g_mapped_page_count = mapped.size();
    for (uint32_t offset = 0U; offset < header.vector_count; ++offset) {
        const uint64_t vector_index = header.first_vector_index + offset;
        bool valid = true;
        VectorCapture captured = execute_vector(
            header, intercepts, svc_conditions, call_returns, trampoline.run, &mapped, vector_index, &valid);
        if (!valid || captured.result.status != SR_FUNCTION_OK) {
            failure_status = !valid ? SR_FUNCTION_INTERNAL_ERROR : captured.result.status;
            failure_vector = vector_index;
            break;
        }
        captured.result.event_offset = static_cast<uint32_t>(events.size());
        captured.result.event_count = static_cast<uint32_t>(captured.events.size());
        const uint32_t change_base = static_cast<uint32_t>(changes.size());
        captured.result.final_memory_change_offset += change_base;
        captured.result.final_observation.memory_change_offset += change_base;
        for (sr_function_event_v1& event : captured.events) {
            event.memory_change_offset += change_base;
        }
        results.push_back(captured.result);
        events.insert(events.end(), captured.events.begin(), captured.events.end());
        changes.insert(changes.end(), captured.changes.begin(), captured.changes.end());
        if (!output_fits(header.max_output_bytes, results.size(), events.size(), changes.size())) {
            failure_status = SR_FUNCTION_OUTPUT_LIMIT;
            failure_vector = vector_index;
            break;
        }
    }
    g_mapped_pages = nullptr;
    g_mapped_page_count = 0U;
    restore_signal_capture(previous, previous_stack, signal_mapping);
    release_trampoline(&trampoline);
    if (failure_status != SR_FUNCTION_OK) {
        return emit_failure(failure_status, failure_vector, started) ? 0 : 74;
    }
    timespec ended{};
    clock_gettime(CLOCK_MONOTONIC, &ended);
    sr_function_output_header_v1 output{};
    output.magic = SR_FUNCTION_OUTPUT_MAGIC;
    output.abi_version = SR_FUNCTION_ABI_VERSION;
    output.header_size = sizeof(output);
    output.status = SR_FUNCTION_OK;
    output.result_count = static_cast<uint32_t>(results.size());
    output.event_count = static_cast<uint32_t>(events.size());
    output.memory_change_count = static_cast<uint32_t>(changes.size());
    output.vector_runs = header.vector_count;
    output.results_offset = sizeof(output);
    output.events_offset = output.results_offset +
        static_cast<uint32_t>(results.size() * sizeof(results[0]));
    output.memory_changes_offset = output.events_offset +
        static_cast<uint32_t>(events.size() * sizeof(events[0]));
    output.total_size = output.memory_changes_offset +
        static_cast<uint32_t>(changes.size() * sizeof(changes[0]));
    output.elapsed_nanoseconds = elapsed_nanoseconds(started, ended);
    const bool written = write_all(STDOUT_FILENO, &output, sizeof(output)) &&
        (results.empty() || write_all(STDOUT_FILENO, results.data(), results.size() * sizeof(results[0]))) &&
        (events.empty() || write_all(STDOUT_FILENO, events.data(), events.size() * sizeof(events[0]))) &&
        (changes.empty() || write_all(STDOUT_FILENO, changes.data(), changes.size() * sizeof(changes[0])));
    return written ? 0 : 74;
}
