/* SR-C3 lifecycle, table validation, host-to-guest calls, resume, and SVC. */

#include "sr_runtime_internal.h"

#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <string.h>

static pthread_mutex_t sr_initialize_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t sr_local_runtime_identity;
_Atomic uintptr_t sr_rt_process_runtime __attribute__((visibility("default")));

enum sr_initializer_state {
    SR_INITIALIZERS_NOT_STARTED = 0,
    SR_INITIALIZERS_RUNNING = 1,
    SR_INITIALIZERS_DONE = 2,
};

static struct {
    pthread_mutex_t lock;
    pthread_cond_t condition;
    _Atomic enum sr_initializer_state state[SR_RUNTIME_MAX_LIBRARIES];
    pthread_t owner[SR_RUNTIME_MAX_LIBRARIES];
    int result[SR_RUNTIME_MAX_LIBRARIES];
} sr_initializers = {
    .lock = PTHREAD_MUTEX_INITIALIZER,
    .condition = PTHREAD_COND_INITIALIZER,
};

static _Atomic uintptr_t sr_svc_handler_bits;

static bool sr_u32_range_inside(uint32_t low, uint64_t size,
                                uint32_t owner_low, uint32_t owner_span) {
    const uint64_t end = (uint64_t)low + size;
    return low >= owner_low && end <= (uint64_t)owner_low + owner_span;
}

static bool sr_nonempty(const char *value) {
    return value != NULL && value[0] != '\0';
}

static bool sr_string_list_contains(const char *const *values, uint32_t count,
                                    const char *wanted) {
    for (uint32_t index = 0; index < count; ++index) {
        if (strcmp(values[index], wanted) == 0) return true;
    }
    return false;
}

static bool sr_table_owns_guest(const struct sr_runtime_tables *tables, uint32_t guest) {
    for (uint32_t index = 0; index < tables->guest_range_count; ++index) {
        if (guest >= tables->guest_ranges[index].low &&
            guest < tables->guest_ranges[index].high) return true;
    }
    return false;
}

static bool sr_dispatch_host_is_owned(const struct sr_runtime_tables *tables,
                                      int32_t host_offset) {
    const uintptr_t host = (uintptr_t)((intptr_t)tables->host_anchor + host_offset);
    Dl_info anchor_info = {0};
    Dl_info host_info = {0};
    return dladdr(tables->host_anchor, &anchor_info) != 0 &&
           dladdr((const void *)host, &host_info) != 0 &&
           anchor_info.dli_fbase != NULL &&
           anchor_info.dli_fbase == host_info.dli_fbase;
}

static bool sr_validate_host_entry(const struct sr_host_map_entry *entry, void *opaque) {
    const struct sr_runtime_tables *tables=opaque;
    const int64_t end=(int64_t)entry->host_offset+entry->host_size;
    return entry->host_size && end<=INT32_MAX+1LL && entry->isa>=1 && entry->isa<=3 &&
        entry->guest_size==(entry->isa==2?2U:4U) &&
        entry->host_offset>=tables->translated_text_offset &&
        end<=(int64_t)tables->translated_text_offset+tables->translated_text_size &&
        sr_table_owns_guest(tables,entry->guest_pc & ~1U);
}

int sr_validate_tables(const struct sr_runtime_tables *tables) {
    if (tables == NULL || tables->abi_version != SR_RUNTIME_ABI_VERSION ||
        tables->host_anchor == NULL || !sr_nonempty(tables->library_name) ||
        !sr_nonempty(tables->build_id) || tables->expected_library_count == 0 ||
        tables->expected_library_count > SR_RUNTIME_MAX_LIBRARIES ||
        tables->expected_libraries == NULL || tables->guest_range_count == 0 ||
        tables->guest_ranges == NULL) return EINVAL;
    if ((tables->image_count != 0 && tables->images == NULL) ||
        (tables->dispatch_count != 0 && tables->dispatch == NULL) ||
        (tables->host_map_count != 0 && tables->host_map == NULL) ||
        tables->host_map_format > SR_HOST_MAP_COMPACT ||
        (tables->host_map_format != 0 && tables->host_map_count == 0) ||
        (tables->dependency_count != 0 && tables->dependencies == NULL) ||
        (tables->function_map_count != 0 && tables->function_map == NULL) ||
        tables->boundary_size > SR_GUEST_BOUNDARY_HI - SR_GUEST_BOUNDARY_LO ||
        (tables->boundary_size != 0 && tables->boundary_bytes == NULL) ||
        (tables->boundary_size != 0 &&
         (tables->boundary_guest_base < SR_GUEST_BOUNDARY_LO ||
          tables->boundary_guest_base % SR_WINDOW_GRANULE != 0 ||
          (uint64_t)tables->boundary_guest_base + tables->boundary_size >
              SR_GUEST_BOUNDARY_HI ||
          !sr_table_owns_guest(tables, tables->boundary_guest_base) ||
          !sr_table_owns_guest(tables, tables->boundary_guest_base +
                                       tables->boundary_size - 1U))) ||
        tables->translated_text_size == 0 ||
        (int64_t)tables->translated_text_offset + tables->translated_text_size > INT32_MAX + 1LL) {
        return EINVAL;
    }

    bool found_self = false;
    for (uint32_t index = 0; index < tables->expected_library_count; ++index) {
        const char *name = tables->expected_libraries[index];
        if (!sr_nonempty(name) ||
            (index != 0 && strcmp(tables->expected_libraries[index - 1], name) >= 0)) {
            return EINVAL;
        }
        if (strcmp(name, tables->library_name) == 0) found_self = true;
    }
    if (!found_self) return EINVAL;
    for (uint32_t index = 0; index < tables->dependency_count; ++index) {
        const char *name = tables->dependencies[index];
        if (!sr_nonempty(name) || strcmp(name, tables->library_name) == 0 ||
            !sr_string_list_contains(tables->expected_libraries,
                                     tables->expected_library_count, name) ||
            (index != 0 && strcmp(tables->dependencies[index - 1], name) >= 0)) {
            return EINVAL;
        }
    }
    for (uint32_t index = 0; index < tables->guest_range_count; ++index) {
        const struct sr_guest_range *range = &tables->guest_ranges[index];
        if (range->low >= range->high ||
            (index != 0 && range->low < tables->guest_ranges[index - 1].high)) return EINVAL;
        /* The runtime's own EH boundary granule is never library-owned. */
        if (range->low < SR_GUEST_RUNTIME_EH_BASE + SR_WINDOW_GRANULE &&
            SR_GUEST_RUNTIME_EH_BASE < range->high) return EINVAL;
    }

    for (uint32_t index = 0; index < tables->image_count; ++index) {
        const struct sr_image_descriptor *image = &tables->images[index];
        const uint64_t end = (uint64_t)image->guest_base + image->span;
        if (image->guest_base < SR_GUEST_IMAGES_LO || end > SR_GUEST_IMAGES_HI ||
            image->guest_base % SR_WINDOW_GRANULE != 0 || image->span == 0 ||
            image->byte_count > image->span ||
            (image->byte_count != 0 && image->bytes == NULL) ||
            !sr_image_runs_valid(image) ||
            (image->init_function != 0 &&
             !sr_u32_range_inside(image->init_function & ~1U, 2, image->guest_base, image->span)) ||
            (image->init_array != 0 &&
             (image->init_array % 4 != 0 ||
              !sr_u32_range_inside(image->init_array, (uint64_t)image->init_array_count * 4,
                                   image->guest_base, image->span))) ||
            (image->init_array == 0 && image->init_array_count != 0) ||
            (image->exidx != 0 &&
             (image->exidx % 4 != 0 ||
              !sr_u32_range_inside(image->exidx, (uint64_t)image->exidx_count * 8,
                                   image->guest_base, image->span))) ||
            (image->exidx == 0 && image->exidx_count != 0) ||
            image->vfp_layout > SR_VFP_LAYOUT_SCALAR_LANES ||
            !sr_table_owns_guest(tables, image->guest_base) ||
            !sr_table_owns_guest(tables, (uint32_t)(end - 1U)) ||
            (image->readonly_high > image->readonly_low &&
             (image->readonly_low < image->guest_base || image->readonly_high > end ||
              image->readonly_low % SR_WINDOW_GRANULE != 0 ||
              image->readonly_high % SR_WINDOW_GRANULE != 0))) {
            return EINVAL;
        }
        for (uint32_t other = 0; other < index; ++other) {
            const uint64_t other_end =
                (uint64_t)tables->images[other].guest_base + tables->images[other].span;
            if (image->guest_base < other_end && tables->images[other].guest_base < end) {
                return EINVAL;
            }
        }
    }

    uint32_t previous_guest = 0;
    for (uint32_t index = 0; index < tables->dispatch_count; ++index) {
        const struct sr_dispatch_entry *entry = &tables->dispatch[index];
        const int64_t host = entry->host_offset;
        const int64_t text_low = tables->translated_text_offset;
        const int64_t text_high = text_low + tables->translated_text_size;
        if (entry->guest == 0 || (entry->guest & 1U) != 0 ||
            (index != 0 && entry->guest <= previous_guest) || entry->isa_mask == 0 ||
            entry->isa_mask > (SR_ISA_ARM | SR_ISA_THUMB) ||
            entry->kind < SR_DISPATCH_FUNCTION || entry->kind > SR_DISPATCH_LANDING ||
            !sr_table_owns_guest(tables, entry->guest) ||
            (entry->kind == SR_DISPATCH_TRAMPOLINE
                 ? !sr_dispatch_host_is_owned(tables, entry->host_offset)
                 : (host < text_low || host >= text_high))) {
            return EINVAL;
        }
        previous_guest = entry->guest;
    }

    int64_t previous_end = INT64_MIN;
    if (tables->host_map_format==SR_HOST_MAP_COMPACT &&
        !sr_pc_map_validate(tables->host_map,tables->host_map_count,
                            sr_validate_host_entry,(void *)tables)) return EINVAL;
    for (uint32_t index = 0; tables->host_map_format==0 && index < tables->host_map_count; ++index) {
        const struct sr_host_map_entry *entry = &tables->host_map[index];
        const int64_t end = (int64_t)entry->host_offset + entry->host_size;
        const int64_t text_low = tables->translated_text_offset;
        const int64_t text_high = text_low + tables->translated_text_size;
        if (entry->host_size == 0 || (int64_t)entry->host_offset < previous_end ||
            end > INT32_MAX + 1LL || entry->isa < 1 || entry->isa > 3 ||
            (entry->guest_size != 2 && entry->guest_size != 4) ||
            (int64_t)entry->host_offset < text_low || end > text_high ||
            !sr_table_owns_guest(tables, entry->guest_pc & ~1U)) {
            return EINVAL;
        }
        previous_end = end;
    }

    previous_end = INT64_MIN;
    for (uint32_t index = 0; index < tables->function_map_count; ++index) {
        const struct sr_function_map_entry *entry = &tables->function_map[index];
        const int64_t end = (int64_t)entry->host_offset + entry->host_size;
        const int64_t text_low = tables->translated_text_offset;
        const int64_t text_high = text_low + tables->translated_text_size;
        if (entry->host_size == 0 || (int64_t)entry->host_offset < previous_end ||
            end > INT32_MAX + 1LL || (int64_t)entry->host_offset < text_low ||
            end > text_high || !sr_table_owns_guest(tables, entry->guest_entry & ~1U)) {
            return EINVAL;
        }
        previous_end = end;
    }
    return 0;
}

static bool sr_same_expected_set(const struct sr_runtime_tables *left,
                                 const struct sr_runtime_tables *right) {
    if (strcmp(left->build_id, right->build_id) != 0 ||
        left->expected_library_count != right->expected_library_count) return false;
    for (uint32_t index = 0; index < left->expected_library_count; ++index) {
        if (strcmp(left->expected_libraries[index], right->expected_libraries[index]) != 0) {
            return false;
        }
    }
    return true;
}

static bool sr_ranges_overlap(uintptr_t left_low, uintptr_t left_high,
                              uintptr_t right_low, uintptr_t right_high) {
    return left_low < right_high && right_low < left_high;
}

static void sr_registration_fatal(const char *reason) {
    pthread_mutex_unlock(&sr_initialize_lock);
    sr_trap_fatal(SR_FATAL_RUNTIME, reason, 0, NULL);
}

static void sr_claim_runtime_instance(void) {
    uintptr_t expected_runtime = 0;
    const uintptr_t local_runtime = (uintptr_t)&sr_local_runtime_identity;
    if (!atomic_compare_exchange_strong_explicit(
            &sr_rt_process_runtime, &expected_runtime, local_runtime,
            memory_order_acq_rel, memory_order_acquire) && expected_runtime != local_runtime) {
        sr_trap_fatal(SR_FATAL_RUNTIME, "second runtime instance", 0, NULL);
    }
}

/* This constructor lives in the runtime archive itself, not in the
   per-library stub archive.  If the bundle is accidentally linked into two
   DSOs, normal ELF symbol preemption makes both copies contend on the same
   exported guard while retaining distinct hidden local identities. */
__attribute__((constructor)) static void sr_runtime_instance_constructor(void) {
    sr_claim_runtime_instance();
}

int sr_rt_register(const struct sr_runtime_tables *tables) {
    const int validation = sr_validate_tables(tables);
    if (validation != 0) return validation;
    sr_claim_runtime_instance();
    pthread_mutex_lock(&sr_initialize_lock);
    uint32_t count = atomic_load_explicit(&sr_state.registration_count, memory_order_relaxed);
    if (count >= SR_RUNTIME_MAX_LIBRARIES) sr_registration_fatal("runtime registry full");
    for (uint32_t index = 0; index < count; ++index) {
        const struct sr_runtime_tables *other = sr_state.registrations[index];
        if (strcmp(other->library_name, tables->library_name) == 0 || other == tables) {
            sr_registration_fatal("duplicate library registration");
        }
        if (!sr_same_expected_set(other, tables)) {
            sr_registration_fatal("link-kit build or library-set mismatch");
        }
        for (uint32_t a = 0; a < tables->guest_range_count; ++a) {
            for (uint32_t b = 0; b < other->guest_range_count; ++b) {
                if (sr_ranges_overlap(tables->guest_ranges[a].low, tables->guest_ranges[a].high,
                                      other->guest_ranges[b].low, other->guest_ranges[b].high)) {
                    sr_registration_fatal("overlapping guest ownership ranges");
                }
            }
        }
        const uintptr_t text_low = (uintptr_t)((intptr_t)tables->host_anchor +
                                               tables->translated_text_offset);
        const uintptr_t other_low = (uintptr_t)((intptr_t)other->host_anchor +
                                                other->translated_text_offset);
        if (sr_ranges_overlap(text_low, text_low + tables->translated_text_size,
                              other_low, other_low + other->translated_text_size)) {
            sr_registration_fatal("overlapping translated text ranges");
        }
    }

    int result = 0;
    if (!atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) {
        sr_state.initial_fpscr = SR_INITIAL_FPSCR;
        result = sr_window_reserve();
        if (result == 0) result = sr_window_install_eh_boundary();
        if (result == 0) result = sr_window_install_kuser_page();
        if (result == 0) result = sr_heap_initialize();
        if (result == 0) result = sr_thread_initialize();
        if (result == 0) result = sr_dispatch_initialize();
        if (result == 0) {
            sr_trap_install();
            atomic_store_explicit(&sr_state.initialized, 1, memory_order_release);
#ifdef SR_ENABLE_LIVE_LOG
            sr_live_start();
#endif
        }
    }
    if (result == 0) {
        result = sr_window_map_boundary(tables->boundary_guest_base,
                                        tables->boundary_bytes, tables->boundary_size);
    }
    for (uint32_t index = 0; result == 0 && index < tables->image_count; ++index) {
        result = sr_window_map_image(&tables->images[index]);
    }
    if (result == 0) result = sr_dispatch_prepare_records(tables, count);
    if (result == 0) result = sr_trap_register_native_image(tables);
    if (result != 0) {
        pthread_mutex_unlock(&sr_initialize_lock);
        return result;
    }
    /* Before publication: no thread can enter this library's text yet. */
    sr_variants_apply(tables);
    sr_state.registrations[count] = tables;
    atomic_store_explicit(&sr_state.registration_count, count + 1U, memory_order_release);
    sr_log(SR_LOG_INFO, "runtime registered: library=%s images=%u dispatch=%u",
           tables->library_name, tables->image_count, tables->dispatch_count);
    pthread_mutex_unlock(&sr_initialize_lock);
    return 0;
}

int sr_rt_start_text(const struct sr_runtime_tables *tables, const char *text,
                     uint32_t address, uint32_t size, uint32_t char_bytes) {
    if (text == NULL || *text == 0) return 0;
    for (uint32_t index = 0; index < tables->image_count; ++index) {
        const struct sr_image_descriptor *image = &tables->images[index];
        if (address - image->guest_base >= image->span) continue;
        const size_t length = strlen(text);
        if (length >= size / char_bytes) return E2BIG;
        if (!sr_window_writable(address, size)) return EFAULT;
        uint8_t *out = sr_guest_pointer(address);
        memset(out, 0, size);
        for (size_t at = 0; at < length; ++at) out[at * char_bytes] = (uint8_t)text[at];
    }
    return 0;
}

int sr_rt_lift_frame_limit(const struct sr_runtime_tables *tables, const char *wanted,
                           uint32_t slot, uint32_t setter, uint32_t getter) {
    if (wanted == NULL || strcmp(wanted, "off") != 0) return 0;
    for (uint32_t index = 0; index < tables->image_count; ++index) {
        const struct sr_image_descriptor *image = &tables->images[index];
        if (slot - image->guest_base >= image->span) continue;
        if (!sr_window_replace_word(slot, setter, getter)) return EFAULT;
        sr_log(SR_LOG_INFO, "the game's own frame limit is off");
    }
    return 0;
}

static int sr_run_one_initializer(uint32_t target) {
    if (target == 0 || target == UINT32_MAX) return 0;
#ifdef SR_M0_DIAGNOSTIC
    sr_log(SR_LOG_INFO, "M0 initializer: target=0x%08x", target);
#endif
    struct sr_thread_context *context = sr_thread_context_current();
    if (context == NULL) return ENOMEM;
    if (context->guest_sp < context->stack_low + 16U) return ENOMEM;
    const uint32_t saved_sp = context->guest_sp;
    const uint32_t empty = (saved_sp - 16U) & ~7U;
    memset(sr_guest_pointer(empty), 0, 16);
    context->guest_sp = empty;
    struct sr_guest_call call = {
        .target = target,
        .arguments = {0, empty, empty, 0},
    };
    const int result = sr_call_guest(&call);
    context->guest_sp = saved_sp;
    if (result != SR_CALL_OK) {
        sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "guest initializer is not dispatchable", target,
                      NULL);
    }
    return 0;
}

static int sr_registration_index(const struct sr_runtime_tables *tables) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t index = 0; index < count; ++index) {
        if (sr_state.registrations[index] == tables) return (int)index;
    }
    return -1;
}

static const struct sr_runtime_tables *sr_registered_library(const char *name) {
    const uint32_t count = atomic_load_explicit(&sr_state.registration_count,
                                                memory_order_acquire);
    for (uint32_t index = 0; index < count; ++index) {
        if (strcmp(sr_state.registrations[index]->library_name, name) == 0) {
            return sr_state.registrations[index];
        }
    }
    return NULL;
}

static int sr_run_guest_initializers(const struct sr_runtime_tables *tables,
                                     bool dependency_walk) {
    if (!atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) return EINVAL;
    const int slot = sr_registration_index(tables);
    if (slot < 0) return EINVAL;
    if (atomic_load_explicit(&sr_initializers.state[slot], memory_order_acquire) ==
        SR_INITIALIZERS_DONE) return sr_initializers.result[slot];
    pthread_mutex_lock(&sr_initializers.lock);
    if (sr_initializers.state[slot] == SR_INITIALIZERS_RUNNING &&
        pthread_equal(sr_initializers.owner[slot], pthread_self())) {
        pthread_mutex_unlock(&sr_initializers.lock);
        return dependency_walk ? ELOOP : 0;
    }
    while (sr_initializers.state[slot] == SR_INITIALIZERS_RUNNING) {
        pthread_cond_wait(&sr_initializers.condition, &sr_initializers.lock);
    }
    if (sr_initializers.state[slot] == SR_INITIALIZERS_DONE) {
        const int result = sr_initializers.result[slot];
        pthread_mutex_unlock(&sr_initializers.lock);
        return result;
    }
    atomic_store_explicit(&sr_initializers.state[slot], SR_INITIALIZERS_RUNNING, memory_order_release);
    sr_initializers.owner[slot] = pthread_self();
    pthread_mutex_unlock(&sr_initializers.lock);

    int result = 0;
    for (uint32_t index = 0; result == 0 && index < tables->dependency_count; ++index) {
        const struct sr_runtime_tables *dependency =
            sr_registered_library(tables->dependencies[index]);
        result = dependency == NULL ? EAGAIN : sr_run_guest_initializers(dependency, true);
    }
    for (uint32_t image_index = 0; result == 0 && image_index < tables->image_count;
         ++image_index) {
        const struct sr_image_descriptor *image = &tables->images[image_index];
        result = sr_run_one_initializer(image->init_function);
        for (uint32_t index = 0; result == 0 && index < image->init_array_count; ++index) {
            uint32_t target = 0;
            if (!sr_guest_read_u32(image->init_array + index * 4U, &target)) {
                result = EFAULT;
                break;
            }
            result = sr_run_one_initializer(target);
        }
    }

    pthread_mutex_lock(&sr_initializers.lock);
    sr_initializers.result[slot] = result;
    atomic_store_explicit(&sr_initializers.state[slot],
                          result == EAGAIN ? SR_INITIALIZERS_NOT_STARTED : SR_INITIALIZERS_DONE,
                          memory_order_release);
    pthread_cond_broadcast(&sr_initializers.condition);
    pthread_mutex_unlock(&sr_initializers.lock);
    return result;
}

int sr_rt_run_guest_initializers(const struct sr_runtime_tables *tables) {
    return sr_run_guest_initializers(tables, false);
}

int sr_rt_enter(const struct sr_runtime_tables *tables) {
    if (!atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) return EINVAL;
    if (sr_thread_context_current() == NULL) return ENOMEM;
    return sr_run_guest_initializers(tables, false);
}

int sr_call_guest(struct sr_guest_call *call) {
    if (call == NULL || !atomic_load_explicit(&sr_state.initialized, memory_order_acquire)) {
        return SR_CALL_NO_CONTEXT;
    }
    struct sr_thread_context *context = sr_thread_context_current();
    if (context == NULL) return SR_CALL_NO_CONTEXT;
    uintptr_t host = sr_call_cached(call->target);
    if (host == 0) {
        const struct sr_runtime_tables *tables = NULL;
        const struct sr_dispatch_entry *entry = sr_dispatch_find(call->target & ~1U, &tables);
        if (entry == NULL || (entry->kind != SR_DISPATCH_FUNCTION &&
                              entry->kind != SR_DISPATCH_CODE_POINTER &&
                              entry->kind != SR_DISPATCH_TRAMPOLINE)) {
            return SR_CALL_INDIRECT_MISS;
        }
        // Entering a library's code first completes its initializers, as a reverse
        // entry does (sr_rt_enter): a mod host may call in before the first entry.
        const int slot = sr_registration_index(tables);
        if (slot >= 0 &&
            atomic_load_explicit(&sr_initializers.state[slot], memory_order_acquire) != SR_INITIALIZERS_DONE &&
            sr_run_guest_initializers(tables, false) != 0) {
            return SR_CALL_NO_CONTEXT;
        }
        const uint16_t required = (call->target & 1U) != 0 ? SR_ISA_THUMB : SR_ISA_ARM;
        if ((entry->isa_mask & required) == 0) return SR_CALL_ISA_MISMATCH;
        host = sr_dispatch_host(tables, entry);
        // An initializer's own nested calls stay unbound until the library is done.
        if (slot < 0 ||
            atomic_load_explicit(&sr_initializers.state[slot], memory_order_acquire) == SR_INITIALIZERS_DONE) {
            sr_call_bind(call->target, tables, entry);
        }
    }
    if (call->stack_argument_count != 0 && call->stack_arguments == NULL) {
        return SR_CALL_STACK_OVERFLOW;
    }
    const uint64_t bytes = (uint64_t)call->stack_argument_count * sizeof(uint32_t);
    if (bytes > context->guest_sp || context->guest_sp - bytes < context->stack_low) {
        return SR_CALL_STACK_OVERFLOW;
    }
    const uint32_t new_sp = (uint32_t)(context->guest_sp - bytes) & ~7U;
    if (new_sp < context->stack_low) return SR_CALL_STACK_OVERFLOW;
    if (bytes != 0) {
        memcpy(sr_guest_pointer(new_sp), call->stack_arguments, (size_t)bytes);
    }

    uint32_t registers[8] = {
        call->arguments[0], call->arguments[1], call->arguments[2], call->arguments[3],
        0, 0, new_sp, 0,
    };
    struct sr_shadow_record boundary = {
        .kind = SR_SHADOW_BOUNDARY,
        .guest_sp_high = new_sp,
        .host_sp = (uint64_t)(uintptr_t)__builtin_frame_address(0),
        .host_fp = (uint64_t)(uintptr_t)__builtin_frame_address(0),
    };
    const uint32_t saved_sp = context->guest_sp;
    context->guest_sp = new_sp;
    sr_shadow_push(context, &boundary);
    ++context->entry_depth;
    sr_enter_guest(context, host, registers, new_sp, sr_state.window);
    --context->entry_depth;
    sr_shadow_pop(context, &boundary);
    context->guest_sp = saved_sp;
    call->result[0] = registers[4];
    call->result[1] = registers[5];
    return registers[6] == new_sp ? SR_CALL_OK : SR_CALL_STACK_IMBALANCE;
}

void sr_shadow_push(struct sr_thread_context *context, struct sr_shadow_record *record) {
    if (context == NULL || record == NULL) {
        sr_trap_fatal(SR_FATAL_RUNTIME, "invalid shadow-stack push", 0, NULL);
    }
    record->link = (struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
    context->shadow_stack_pointer = (uint64_t)(uintptr_t)record;
}

void sr_shadow_pop(struct sr_thread_context *context, struct sr_shadow_record *record) {
    if (context == NULL || record == NULL ||
        context->shadow_stack_pointer != (uint64_t)(uintptr_t)record) {
        sr_trap_fatal(SR_FATAL_RUNTIME, "shadow-stack pop mismatch", 0, NULL);
    }
    context->shadow_stack_pointer = (uint64_t)(uintptr_t)record->link;
}

static void sr_snapshot_from_resume(struct sr_guest_snapshot *snapshot,
                                    const struct sr_thread_context *context) {
    memset(snapshot, 0, sizeof(*snapshot));
    memcpy(snapshot->r, context->resume_core, sizeof(snapshot->r));
    snapshot->nzcv = context->resume_nzcv >> 28;
    snapshot->fpscr = context->fpscr_image;
    snapshot->q_flag = context->q_flag;
    snapshot->ge_bits = context->ge_bits;
    memcpy(snapshot->q, context->resume_vectors, sizeof(snapshot->q));
    snapshot->guest_pc_known = 1;
    snapshot->guest_pc_source = SR_PC_SPILL_MAP;
    snapshot->vectors_known = 1;
    snapshot->context = context;
}

void sr_rt_signal_unsupported(uint32_t signal_number) {
    struct sr_thread_context *context = sr_thread_context_peek();
    struct sr_guest_snapshot snapshot;
    struct sr_guest_snapshot *pointer = NULL;
    if (context != NULL) {
        sr_snapshot_from_resume(&snapshot, context);
        snapshot.guest_pc_known = 0;
        pointer = &snapshot;
    }
    sr_trap_fatal(SR_TRAP_SIGNAL_UNSUPPORTED,
                  "guest signal handler cannot resume a fault", signal_number, pointer);
}

uint64_t sr_resume_prepare(struct sr_thread_context *context) {
    if (!sr_thread_context_registered(context)) {
        sr_trap_fatal(SR_FATAL_RUNTIME, "resume with invalid thread context", 0, NULL);
    }
    const uint32_t target = context->resume_target;
    const bool longjmp = context->resume_kind == SR_RESUME_LONGJMP;
    const struct sr_runtime_tables *target_tables = sr_tables_for_guest(target & ~1U);
    if (target_tables == NULL) {
        struct sr_guest_snapshot snapshot;
        sr_snapshot_from_resume(&snapshot, context);
        sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "resume target is outside registered images",
                      target, &snapshot);
    }
    const uint32_t guest_sp = context->resume_core[13];
    uint32_t crossed_entries = 0;
    for (struct sr_shadow_record *record =
             (struct sr_shadow_record *)(uintptr_t)context->shadow_stack_pointer;
         record != NULL; record = record->link) {
        if (record->kind == SR_SHADOW_BOUNDARY || record->kind == SR_SHADOW_HOOK) {
            /* siglongjmp may leave a guest signal handler: the host frames
               it discards are the interrupted code's, exactly as natively. */
            if (longjmp && record->kind == SR_SHADOW_BOUNDARY && record->link != NULL &&
                record->link->kind == SR_SHADOW_SIGNAL) {
                ++crossed_entries;
                record = record->link;
                continue;
            }
            struct sr_guest_snapshot snapshot;
            sr_snapshot_from_resume(&snapshot, context);
            sr_trap_fatal(SR_TRAP_EH_ACROSS_HOST,
                          longjmp ? "longjmp crossed a host boundary" :
                                    "exception crossed a host boundary",
                          target, &snapshot);
        }
        const struct sr_eh_function *function = record->function;
        if (record->kind != SR_SHADOW_CATCH || function == NULL ||
            (target & ~1U) < function->guest_low || (target & ~1U) >= function->guest_high ||
            !sr_table_owns_guest(target_tables, function->guest_low) ||
            !sr_table_owns_guest(target_tables, function->guest_high - 1U) ||
            guest_sp > record->guest_sp_high) {
            continue;
        }
        /* A C# finally block is called inside its method's frame and has a
           record of its own at that sp. The method was entered above it. */
        const struct sr_shadow_record *outer = record->link;
        if (guest_sp == record->guest_sp_high && outer != NULL && outer->kind == SR_SHADOW_CATCH &&
            outer->function == function && outer->guest_sp_high >= guest_sp) {
            continue;
        }
        uint32_t low = 0;
        uint32_t high = function->pad_count;
        while (low < high) {
            const uint32_t middle = low + (high - low) / 2;
            if (function->pads[middle].guest_pc < target) low = middle + 1;
            else high = middle;
        }
        if (low < function->pad_count && function->pads[low].guest_pc == target) {
            const uintptr_t pad = (uintptr_t)function->pads[low].host_address;
            if (sr_tables_for_host(pad) != target_tables) break;
            if (crossed_entries > context->entry_depth) break;
            context->entry_depth -= crossed_entries;
            context->resume_host_sp = record->host_sp;
            context->resume_host_fp = record->host_fp;
            context->shadow_stack_pointer = (uint64_t)(uintptr_t)record;
            return function->pads[low].host_address;
        }
        break;
    }
    struct sr_guest_snapshot snapshot;
    sr_snapshot_from_resume(&snapshot, context);
    sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "resume target has no catch pad", target, &snapshot);
}

void sr_rt_longjmp(struct sr_thread_context *context, uint32_t env, uint32_t value) {
    if (!sr_thread_context_registered(context)) {
        sr_trap_fatal(SR_FATAL_RUNTIME, "longjmp with invalid thread context", env, NULL);
    }
    if (env > UINT32_MAX - SR_JMPBUF_BYTES || !sr_window_readable(env, SR_JMPBUF_BYTES)) {
        sr_trap_fatal(SR_TRAP_WINDOW_RANGE, "longjmp buffer is outside guest memory", env, NULL);
    }
    uint32_t words[SR_JMPBUF_BYTES / 4];
    memcpy(words, sr_guest_pointer(env), sizeof(words));
    if (words[0] != SR_JMPBUF_MAGIC || (words[SR_JMPBUF_FLAGS / 4] & ~1U) != 0) {
        sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "longjmp buffer was not written by setjmp", env,
                      NULL);
    }
    if (words[SR_JMPBUF_THREAD / 4] != context->thread_ordinal) {
        sr_trap_fatal(SR_TRAP_INDIRECT_MISS, "longjmp buffer belongs to another thread", env,
                      NULL);
    }
    if ((words[SR_JMPBUF_FLAGS / 4] & 1U) != 0) {
        /* ARM32 sigset_t covers signals 1-32; the rest stay as they are. */
        const uint32_t saved = words[SR_JMPBUF_SIGMASK / 4];
        sigset_t mask;
        pthread_sigmask(SIG_SETMASK, NULL, &mask);
        for (int signal_number = 1; signal_number <= 32; ++signal_number) {
            if ((saved >> (signal_number - 1)) & 1U) sigaddset(&mask, signal_number);
            else sigdelset(&mask, signal_number);
        }
        pthread_sigmask(SIG_SETMASK, &mask, NULL);
    }
    memset(context->resume_core, 0, sizeof(context->resume_core));
    memset(context->resume_vectors, 0, sizeof(context->resume_vectors));
    context->resume_core[0] = value != 0 ? value : 1U;
    memcpy(&context->resume_core[4], &words[SR_JMPBUF_CORE / 4], 8 * sizeof(uint32_t));
    context->resume_core[13] = words[SR_JMPBUF_SP / 4];
    context->resume_core[14] = words[SR_JMPBUF_LR / 4];
    context->resume_core[15] = words[SR_JMPBUF_LR / 4];
    memcpy(context->resume_vectors[4], &words[SR_JMPBUF_VECTORS / 4], 64);
    context->resume_nzcv = 0;
    context->resume_target = words[SR_JMPBUF_LR / 4];
    context->resume_kind = SR_RESUME_LONGJMP;
    context->fpscr_image = words[SR_JMPBUF_FPSCR / 4];
    context->reserved0 = 0; /* The resumed boundary has architectural FP homes. */
    sr_resume_from_context(context);
}

void sr_runtime_set_svc_handler(sr_svc_handler handler) {
    atomic_store_explicit(&sr_svc_handler_bits, (uintptr_t)handler, memory_order_release);
}

void sr_snapshot_from_spill(struct sr_guest_snapshot *snapshot,
                            const struct sr_guest_spill *spill, uintptr_t host_pc,
                            uintptr_t host_fp, uintptr_t host_sp) {
    memset(snapshot, 0, sizeof(*snapshot));
    if (spill == NULL) return;
    for (uint32_t index = 0; index < 4; ++index) snapshot->r[index] = (uint32_t)spill->x[index];
    for (uint32_t index = 0; index < 8; ++index) {
        snapshot->r[4 + index] = (uint32_t)spill->x19_x28[index];
    }
    snapshot->r[12] = (uint32_t)spill->x9;
    snapshot->r[13] = (uint32_t)spill->x19_x28[8];
    snapshot->r[14] = (uint32_t)spill->x10;
    snapshot->nzcv = (uint32_t)(spill->nzcv >> 28) & 0xfU;
    memcpy(snapshot->q, spill->q, sizeof(snapshot->q));
    snapshot->vectors_known = 1;
    snapshot->host_pc = host_pc;
    snapshot->host_fp = host_fp;
    snapshot->host_sp = host_sp;
    struct sr_host_map_entry mapped;
    if (sr_host_map_lookup(host_pc, &snapshot->tables, &mapped)) {
        snapshot->r[15] = mapped.guest_pc;
        snapshot->guest_pc_known = 1;
        snapshot->guest_pc_source = SR_PC_HOST_MAP;
    }
    sr_snapshot_guest_vectors(snapshot);
    const struct sr_thread_context *context = (const void *)(uintptr_t)spill->x15;
    if (sr_thread_context_registered(context)) {
        snapshot->context = context;
        snapshot->fpscr = sr_fp_status_materialized(context->fpscr_image,
            (uint32_t)spill->fpsr, context->reserved0);
        /* Calls and SVCs close register regions. An unexpected dirty spill
         * lacks the full scratch bank; never report stale homes as known. */
        if ((context->reserved0 & (SR_FP_LANES_CACHED | SR_FP_SIMD_PENDING | SR_FP_VECTOR_PENDING)) != 0)
            snapshot->vectors_known = 0;
        snapshot->q_flag = context->q_flag;
        snapshot->ge_bits = context->ge_bits;
    }
}

void sr_svc_dispatch(struct sr_guest_spill *spill) {
    const sr_svc_handler handler =
        (sr_svc_handler)atomic_load_explicit(&sr_svc_handler_bits, memory_order_acquire);
    struct sr_thread_context *context = (void *)(uintptr_t)spill->x15;
    if (handler != NULL && handler(context, (uint32_t)spill->x16, spill) == 0) return;
    struct sr_guest_snapshot snapshot;
    sr_snapshot_from_spill(&snapshot, spill,
                           spill->host_lr >= 4 ? (uintptr_t)spill->host_lr - 4 : 0,
                           (uintptr_t)spill->host_fp, (uintptr_t)spill + SR_SPILL_BYTES);
    sr_trap_fatal(SR_TRAP_SYSCALL_UNSUPPORTED, "unsupported guest syscall",
                  (uint32_t)spill->x19_x28[3], &snapshot);
}
