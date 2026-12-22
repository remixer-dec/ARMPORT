/* SR-C3 guest/host dispatch tables and direct-mapped transfer cache. */

#include "sr_runtime_internal.h"

#include <errno.h>
#include <limits.h>
#include <sys/mman.h>

_Atomic uintptr_t sr_dispatch_cache[SR_DISPATCH_CACHE_ENTRIES]
    __attribute__((aligned(64), visibility("hidden")));
/* Each translated library probes this cache from its own sr_dispatch_call
   (sr_stubs.S) through one GOT load, so a hit never enters the runtime. */
extern _Atomic uintptr_t sr_rt_dispatch_cache[SR_DISPATCH_CACHE_ENTRIES]
    __attribute__((alias("sr_dispatch_cache"), visibility("default")));

static uint32_t sr_dispatch_cache_index(uint32_t target) {
    return ((target >> 1) ^ (target >> 13)) & SR_DISPATCH_CACHE_MASK;
}

/* Dynamic ABI adapters use distinct, permanently retained guest heap tokens.
 * Records are immutable after release publication, including cache readers.
 * No source dispatch entry, ISA gate or existing cache identity is changed. */
#define SR_HOSTCALL_LIMIT 256U
static struct sr_dispatch_cache_record sr_hostcalls[SR_HOSTCALL_LIMIT];
static atomic_uint sr_hostcall_count;
static pthread_mutex_t sr_hostcall_lock = PTHREAD_MUTEX_INITIALIZER;

static const struct sr_dispatch_cache_record *sr_hostcall_find(uint32_t target) {
    unsigned count = atomic_load_explicit(&sr_hostcall_count, memory_order_acquire);
    for (unsigned i = 0; i < count; ++i)
        if (sr_hostcalls[i].guest == target) return &sr_hostcalls[i];
    return NULL;
}

/* The kernel user helpers have fixed addresses in every process and are ARM
   code: a target with the Thumb bit is not one. */
static const struct sr_dispatch_cache_record sr_kuser_helpers[] = {
    {.guest = SR_KUSER_CMPXCHG64, .host = (uintptr_t)sr_kuser_cmpxchg64},
    {.guest = SR_KUSER_MEMORY_BARRIER, .host = (uintptr_t)sr_kuser_memory_barrier},
    {.guest = SR_KUSER_CMPXCHG, .host = (uintptr_t)sr_kuser_cmpxchg},
    {.guest = SR_KUSER_GET_TLS, .host = (uintptr_t)sr_kuser_get_tls},
};

/* Targets the runtime itself provides, outside every library's tables. */
static const struct sr_dispatch_cache_record *sr_runtime_target_find(uint32_t target) {
    if (target < SR_KUSER_PAGE) return sr_hostcall_find(target);
    for (unsigned i = 0; i < sizeof(sr_kuser_helpers) / sizeof(sr_kuser_helpers[0]); ++i)
        if (sr_kuser_helpers[i].guest == target) return &sr_kuser_helpers[i];
    return NULL;
}

uint32_t sr_rt_register_hostcall(void (*adapter)(void)) {
    if (adapter == NULL || !atomic_load_explicit(&sr_state.initialized, memory_order_acquire))
        return 0;
    pthread_mutex_lock(&sr_hostcall_lock);
    unsigned count = atomic_load_explicit(&sr_hostcall_count, memory_order_relaxed);
    for (unsigned i = 0; i < count; ++i) {
        if (sr_hostcalls[i].host == (uintptr_t)adapter) {
            uint32_t guest = sr_hostcalls[i].guest;
            pthread_mutex_unlock(&sr_hostcall_lock); return guest;
        }
    }
    uint32_t guest = count < SR_HOSTCALL_LIMIT ? sr_rt_heap_calloc(1, 4) : 0;
    if (guest != 0) {
        sr_hostcalls[count] = (struct sr_dispatch_cache_record){.guest=guest, .host=(uintptr_t)adapter};
        atomic_store_explicit(&sr_hostcall_count, count+1, memory_order_release);
    }
    pthread_mutex_unlock(&sr_hostcall_lock);
    return guest;
}

/* Registration validates each table's ranges as sorted and disjoint: reject
   outside a table's span, then binary-search its ranges. */
const struct sr_runtime_tables *sr_tables_for_guest(uint32_t guest) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t table_index = 0; table_index < count; ++table_index) {
        const struct sr_runtime_tables *tables = sr_state.registrations[table_index];
        const struct sr_guest_range *ranges = tables->guest_ranges;
        uint32_t low = 0;
        uint32_t high = tables->guest_range_count;
        if (guest < ranges[0].low || guest >= ranges[high - 1U].high) continue;
        while (low < high) {
            const uint32_t middle = low + (high - low) / 2;
            if (ranges[middle].high <= guest) low = middle + 1;
            else high = middle;
        }
        if (guest >= ranges[low].low) return tables;
    }
    return NULL;
}

const struct sr_runtime_tables *sr_tables_for_host(uintptr_t host_pc) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t index = 0; index < count; ++index) {
        const struct sr_runtime_tables *tables = sr_state.registrations[index];
        const uintptr_t low = (uintptr_t)((intptr_t)tables->host_anchor +
                                          tables->translated_text_offset);
        if (host_pc >= low && host_pc - low < tables->translated_text_size) return tables;
    }
    return NULL;
}

const struct sr_dispatch_entry *sr_dispatch_find(
    uint32_t guest_without_isa, const struct sr_runtime_tables **owner) {
    const struct sr_runtime_tables *tables = sr_tables_for_guest(guest_without_isa);
    if (owner != NULL) *owner = tables;
    if (tables == NULL || tables->dispatch == NULL) return NULL;
    uint32_t low = 0;
    uint32_t high = tables->dispatch_count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2;
        const uint32_t value = tables->dispatch[middle].guest;
        if (value < guest_without_isa) low = middle + 1;
        else high = middle;
    }
    if (low == tables->dispatch_count ||
        tables->dispatch[low].guest != guest_without_isa) return NULL;
    return &tables->dispatch[low];
}

uintptr_t sr_dispatch_host(const struct sr_runtime_tables *tables,
                           const struct sr_dispatch_entry *entry) {
    if (entry == NULL || tables == NULL) return 0;
    return (uintptr_t)((intptr_t)tables->host_anchor + entry->host_offset);
}

uintptr_t sr_host_map_start(const struct sr_runtime_tables *tables,
                            const struct sr_host_map_entry *entry) {
    if (entry == NULL || tables == NULL) return 0;
    return (uintptr_t)((intptr_t)tables->host_anchor + entry->host_offset);
}

bool sr_host_map_lookup(uintptr_t host_pc, const struct sr_runtime_tables **owner,
                        struct sr_host_map_entry *out) {
    const struct sr_runtime_tables *tables = sr_tables_for_host(host_pc);
    if (owner != NULL) *owner = tables;
    if (tables == NULL || tables->host_map == NULL || tables->host_map_count == 0) return false;
    const int64_t delta = (int64_t)host_pc - (int64_t)(uintptr_t)tables->host_anchor;
    if (delta < INT32_MIN || delta > INT32_MAX) return false;
    if (tables->host_map_format == SR_HOST_MAP_COMPACT)
        return sr_pc_map_lookup(tables->host_map,tables->host_map_count,delta,out);
    if (tables->host_map_format != 0) return false;
    uint32_t low = 0;
    uint32_t high = tables->host_map_count;
    while (low < high) {
        const uint32_t middle = low + (high - low) / 2;
        if ((int64_t)tables->host_map[middle].host_offset <= delta) low = middle + 1;
        else high = middle;
    }
    if (low == 0) return false;
    const struct sr_host_map_entry *entry = &tables->host_map[low - 1];
    const int64_t end = (int64_t)entry->host_offset + entry->host_size;
    if (delta >= end) return false;
    *out = *entry;
    return true;
}

/* Native-to-guest calls (sr_call_guest) bind each target once. Slots hold the
   immutable dispatch records of callable entries whose library finished its
   initializers, so a hit needs no other check. */
static _Atomic uintptr_t sr_call_cache[SR_DISPATCH_CACHE_ENTRIES];

int sr_dispatch_initialize(void) {
    for (uint32_t index = 0; index < SR_DISPATCH_CACHE_ENTRIES; ++index) {
        atomic_store_explicit(&sr_dispatch_cache[index], 0, memory_order_release);
        atomic_store_explicit(&sr_call_cache[index], 0, memory_order_release);
    }
    return 0;
}

int sr_dispatch_prepare_records(const struct sr_runtime_tables *tables,
                                uint32_t registration_index) {
    if (tables == NULL || registration_index >= SR_RUNTIME_MAX_LIBRARIES) {
        return EINVAL;
    }
    if (tables->dispatch_count == 0) {
        sr_state.dispatch_records[registration_index] = NULL;
        return 0;
    }
    const size_t count = (size_t)tables->dispatch_count * 2U;
    const size_t bytes = count * sizeof(struct sr_dispatch_cache_record);
    struct sr_dispatch_cache_record *records = mmap(
        NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0
    );
    if (records == MAP_FAILED) return errno != 0 ? errno : ENOMEM;
    for (uint32_t index = 0; index < tables->dispatch_count; ++index) {
        const struct sr_dispatch_entry *entry = &tables->dispatch[index];
        const uintptr_t host = sr_dispatch_host(tables, entry);
        records[(size_t)index * 2U] = (struct sr_dispatch_cache_record){
            .guest = entry->guest,
            .host = host,
        };
        records[(size_t)index * 2U + 1U] = (struct sr_dispatch_cache_record){
            .guest = entry->guest | 1U,
            .host = host,
        };
    }
    if (mprotect(records, bytes, PROT_READ) != 0) {
        const int failure = errno != 0 ? errno : EACCES;
        (void)munmap(records, bytes);
        return failure;
    }
    sr_state.dispatch_records[registration_index] = records;
    return 0;
}

_Static_assert(offsetof(struct sr_dispatch_cache_record, guest) ==
               SR_DISPATCH_CACHE_RECORD_GUEST, "dispatch cache guest offset");
_Static_assert(offsetof(struct sr_dispatch_cache_record, host) ==
               SR_DISPATCH_CACHE_RECORD_HOST, "dispatch cache host offset");
_Static_assert(sizeof(struct sr_dispatch_cache_record) ==
               SR_DISPATCH_CACHE_RECORD_BYTES, "dispatch cache record size");

static const struct sr_dispatch_cache_record *sr_dispatch_record(
    const struct sr_runtime_tables *tables, const struct sr_dispatch_entry *entry,
    uint32_t target) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t index = 0; index < count; ++index) {
        if (sr_state.registrations[index] != tables) continue;
        const ptrdiff_t dispatch_index = entry - tables->dispatch;
        if (dispatch_index < 0 || (uint64_t)dispatch_index >= tables->dispatch_count) return NULL;
        const struct sr_dispatch_cache_record *records = sr_state.dispatch_records[index];
        return records == NULL ? NULL :
            &records[(size_t)dispatch_index * 2U + (target & 1U)];
    }
    return NULL;
}

uintptr_t sr_call_cached(uint32_t target) {
    const struct sr_dispatch_cache_record *record =
        (const struct sr_dispatch_cache_record *)atomic_load_explicit(
            &sr_call_cache[sr_dispatch_cache_index(target)], memory_order_acquire);
    return record != NULL && record->guest == target ? record->host : 0;
}

void sr_call_bind(uint32_t target, const struct sr_runtime_tables *tables,
                  const struct sr_dispatch_entry *entry) {
    const struct sr_dispatch_cache_record *record = sr_dispatch_record(tables, entry, target);
    if (record != NULL && record->guest == target) {
        atomic_store_explicit(&sr_call_cache[sr_dispatch_cache_index(target)],
                              (uintptr_t)record, memory_order_release);
    }
}

static void sr_dispatch_snapshot(struct sr_guest_snapshot *snapshot,
                                 const struct sr_guest_spill *spill, uint64_t kind) {
    const uintptr_t call_pc = kind == 0 && spill->host_lr >= 4 ?
        (uintptr_t)spill->host_lr - 4 : 0;
    sr_snapshot_from_spill(snapshot, spill, call_pc, (uintptr_t)spill->host_fp,
                           (uintptr_t)spill + SR_SPILL_BYTES);
    if (call_pc != 0 && snapshot->guest_pc_known) snapshot->guest_pc_source = SR_PC_SPILL_MAP;
}

uint64_t sr_dispatch_resolve(uint32_t target, uint64_t kind,
                             struct sr_guest_spill *spill) {
    struct sr_guest_snapshot snapshot;
    const struct sr_runtime_tables *tables = NULL;
    const struct sr_dispatch_cache_record *adapter = sr_runtime_target_find(target);
    if (adapter != NULL && kind <= 1) {
        atomic_store_explicit(&sr_dispatch_cache[sr_dispatch_cache_index(target)],
                              (uintptr_t)adapter, memory_order_release);
        return adapter->host;
    }
    if ((target & ~1U) == SR_EH_BOUNDARY_PERSONALITY && kind == 0) {
        /* The guest unwinder reached the host-boundary index entry: r0 is
           the personality's _Unwind_State.  A backtrace ends here; an
           exception would have to cross host frames. */
        if ((spill->x[0] & SR_EH_US_FORCE_UNWIND) != 0) {
            return (uint64_t)(uintptr_t)sr_eh_boundary_end;
        }
        sr_dispatch_snapshot(&snapshot, spill, kind);
        sr_trap_fatal(SR_TRAP_EH_ACROSS_HOST, "exception reached a host-to-guest boundary",
                      (uint32_t)spill->x[1], &snapshot);
    }
    const struct sr_dispatch_entry *entry = sr_dispatch_find(target & ~1U, &tables);
    if (entry == NULL || entry->kind == SR_DISPATCH_LANDING || kind > 1) {
        sr_dispatch_snapshot(&snapshot, spill, kind);
        sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "indirect dispatch miss", target, &snapshot);
    }
    const uint16_t required = (target & 1U) != 0 ? SR_ISA_THUMB : SR_ISA_ARM;
    if ((entry->isa_mask & required) == 0) {
        sr_dispatch_snapshot(&snapshot, spill, kind);
        sr_trap_fatal(SR_TRAP_ISA_MISMATCH, "dispatch ISA mismatch", target, &snapshot);
    }
    const uintptr_t host = sr_dispatch_host(tables, entry);
    const struct sr_dispatch_cache_record *record =
        sr_dispatch_record(tables, entry, target);
    if (record == NULL || record->guest != target || record->host != host) {
        sr_dispatch_snapshot(&snapshot, spill, kind);
        sr_trap_fatal(SR_FATAL_RUNTIME, "dispatch cache record unavailable", target, &snapshot);
    }
    atomic_store_explicit(&sr_dispatch_cache[sr_dispatch_cache_index(target)],
                          (uintptr_t)record,
                          memory_order_release);
    return host;
}

void *sr_guest_to_host(uint32_t guest_address) {
    const struct sr_dispatch_cache_record *adapter = sr_runtime_target_find(guest_address);
    if (adapter != NULL) return (void *)adapter->host;
    const struct sr_runtime_tables *tables = NULL;
    const struct sr_dispatch_entry *entry = sr_dispatch_find(guest_address & ~1U, &tables);
    if (entry == NULL) return NULL;
    const uint16_t required = (guest_address & 1U) != 0 ? SR_ISA_THUMB : SR_ISA_ARM;
    if ((entry->isa_mask & required) == 0) return NULL;
    return (void *)sr_dispatch_host(tables, entry);
}

void *sr_rt_guest_entry(uint32_t guest_address) {
    const struct sr_runtime_tables *tables = NULL;
    const struct sr_dispatch_entry *entry = sr_dispatch_find(guest_address & ~1U, &tables);
    if (entry == NULL || entry->kind != SR_DISPATCH_FUNCTION) return NULL;
    const uint16_t required = (guest_address & 1U) != 0 ? SR_ISA_THUMB : SR_ISA_ARM;
    if ((entry->isa_mask & required) == 0) return NULL;
    return (void *)sr_dispatch_host(tables, entry);
}

uint32_t sr_rt_guest_vfp_layout(uint32_t guest_address) {
    const struct sr_runtime_tables *tables = sr_tables_for_guest(guest_address);
    return tables != NULL ? sr_image_vfp_layout(tables, guest_address) : UINT32_MAX;
}

uint32_t sr_host_to_guest(const void *host_pc) {
    struct sr_host_map_entry entry;
    return sr_host_map_lookup((uintptr_t)host_pc,NULL,&entry) ? entry.guest_pc & ~1U : 0;
}

#ifdef SR_DISPATCH_PROFILE
/* Diagnostic-only dispatch recorder (never shipped). The runtime stubs call
   it before probing the cache. It counts cache hits, cold misses and
   conflict misses, and a (call-site guest PC, target) histogram. A jump has
   no return address, so its site is 0. sr_rt_dispatch_profile_dump writes
   one aggregate block to the log at error level, so that no log level hides
   it; tools/sr_dispatch_profile_report.py reads it. */
#define SR_PROFILE_SLOTS 65536U
#define SR_PROFILE_DUMP_PERIOD (UINT64_C(1) << 26)
static _Atomic uint64_t sr_profile_keys[SR_PROFILE_SLOTS];
static _Atomic uint64_t sr_profile_counts[SR_PROFILE_SLOTS];
static _Atomic uint64_t sr_profile_calls, sr_profile_hits, sr_profile_cold, sr_profile_conflict,
    sr_profile_dropped;
static pthread_mutex_t sr_profile_dump_lock = PTHREAD_MUTEX_INITIALIZER;


SR_HIDDEN void sr_dispatch_profile_note(uint32_t target, uint64_t kind, uint64_t host_lr) {
    const uintptr_t slot =
        atomic_load_explicit(&sr_dispatch_cache[sr_dispatch_cache_index(target)],
                             memory_order_acquire);
    if (slot == 0) atomic_fetch_add_explicit(&sr_profile_cold, 1, memory_order_relaxed);
    else if (((const struct sr_dispatch_cache_record *)slot)->guest == target)
        atomic_fetch_add_explicit(&sr_profile_hits, 1, memory_order_relaxed);
    else atomic_fetch_add_explicit(&sr_profile_conflict, 1, memory_order_relaxed);
    uint32_t site = 0;
    struct sr_host_map_entry entry;
    if (kind == 0 && host_lr >= 4 && sr_host_map_lookup((uintptr_t)host_lr - 4, NULL, &entry))
        site = entry.guest_pc;
    /* Key 0 marks a free slot; a (site 0, target 0) pair is never recorded. */
    const uint64_t key = (uint64_t)site << 32 | target;
    uint32_t index = (uint32_t)((key * UINT64_C(0x9e3779b97f4a7c15)) >> 48);
    bool stored = false;
    for (uint32_t probe = 0; key != 0 && probe < 64; ++probe, index = (index + 1) % SR_PROFILE_SLOTS) {
        uint64_t current = atomic_load_explicit(&sr_profile_keys[index], memory_order_acquire);
        if (current == 0 && atomic_compare_exchange_strong_explicit(
                &sr_profile_keys[index], &current, key, memory_order_acq_rel, memory_order_acquire))
            current = key;
        if (current == key) {
            atomic_fetch_add_explicit(&sr_profile_counts[index], 1, memory_order_relaxed);
            stored = true;
            break;
        }
    }
    if (!stored) atomic_fetch_add_explicit(&sr_profile_dropped, 1, memory_order_relaxed);
    if (atomic_fetch_add_explicit(&sr_profile_calls, 1, memory_order_relaxed) % SR_PROFILE_DUMP_PERIOD
            == SR_PROFILE_DUMP_PERIOD - 1)
        sr_rt_dispatch_profile_dump();
}

SR_API void sr_rt_dispatch_profile_dump(void) {
    if (pthread_mutex_trylock(&sr_profile_dump_lock) != 0) return;
    static uint32_t generation;
    ++generation;
    uint32_t used = 0;
    for (uint32_t index = 0; index < SR_PROFILE_SLOTS; ++index) {
        const uint64_t key = atomic_load_explicit(&sr_profile_keys[index], memory_order_acquire);
        const uint64_t count = atomic_load_explicit(&sr_profile_counts[index], memory_order_relaxed);
        if (key == 0 || count == 0) continue;
        ++used;
        sr_log(SR_LOG_ERROR, "sr-dispatch-site dump=%u site=0x%08x target=0x%08x count=%llu",
               generation, (uint32_t)(key >> 32), (uint32_t)key, (unsigned long long)count);
    }
    sr_log(SR_LOG_ERROR, "sr-dispatch-profile dump=%u calls=%llu hits=%llu cold=%llu conflict=%llu "
           "sites=%u dropped=%llu", generation,
           (unsigned long long)atomic_load(&sr_profile_calls),
           (unsigned long long)atomic_load(&sr_profile_hits),
           (unsigned long long)atomic_load(&sr_profile_cold),
           (unsigned long long)atomic_load(&sr_profile_conflict), used,
           (unsigned long long)atomic_load(&sr_profile_dropped));
    pthread_mutex_unlock(&sr_profile_dump_lock);
}
#endif
