/* ARM32 stream scanner boundary. All provider pointers address bounded owned
 * storage; overlapping guest outputs share bytes, including partial writes.
 * Native FILE and va_list objects never enter the guest window. */
#include <stdio_ext.h>

struct sr_scan_arg {
    uint32_t guest, bytes, extent;
    unsigned limit, unit;
    int before, after, guarded;
};
struct sr_scan_block { uint64_t low, high; uint8_t *allocation, *data; };
struct sr_scan_plan {
    struct sr_printf_plan text;
    struct sr_scan_arg *args;
    struct sr_scan_block *blocks;
    unsigned count, block_count;
};

static unsigned sr_scan_capacity(struct sr_marshal_frame *frame, uint32_t guest, size_t longest) {
    if (!guest) return 0;
    uint64_t left = (UINT64_C(1) << 32) - guest;
    unsigned high = left < longest ? (unsigned)left : (unsigned)longest;
    unsigned low = 0;
    /* Validity of a contiguous prefix is monotone; avoid a per-byte scan. */
    while (low < high) {
        unsigned middle = low + (high - low + 1)/2;
        if (sr_hle_window_valid(frame->window, guest, middle, false) &&
            sr_hle_window_valid(frame->window, guest, middle, true)) low = middle;
        else high = middle - 1;
    }
    return low;
}

/* A string scan cannot convert more units than its input has bytes; a stream
 * has no known length and keeps the graph limit. */
static int sr_scan_parse(struct sr_scan_plan *plan, struct sr_marshal_frame *frame,
                          const char *format, size_t input_bytes, struct sr_hle_cursor *incoming) {
    const size_t limit = incoming ? MARSHAL_TEXT_LIMIT : MARSHAL_GRAPH_LIMIT;
    const size_t source_bytes = strlen(format) + 1;
    struct sr_va32_cursor cursor = {.window = frame->window, .next = frame->core[2],
                                    .opaque = frame, .readable = sr_printf_readable};
    while (*format) {
        const char *literal = format;
        while (*format && *format != '%') ++format;
        int error = sr_printf_bytes(&plan->text, literal, (size_t)(format - literal));
        if (error) return error;
        if (!*format) break;
        ++format;
        if (*format == '%') {
            ++format;
            if ((error = sr_printf_bytes(&plan->text, "%%", 2))) return error;
            continue;
        }
        if (plan->count == MARSHAL_GRAPH_ITEMS) return EOVERFLOW;
        int suppress = *format == '*';
        if (suppress) ++format;
        const char *width_start = format;
        unsigned width;
        if ((error = sr_printf_number(&format, &width))) return error;
        if (format != width_start && !width) return EINVAL;
        if (width > MARSHAL_GRAPH_LIMIT) return EOVERFLOW;
        enum { NONE, HH, H, L, LL, J, Z, T, LD } length = NONE;
        if (format[0] == 'h' && format[1] == 'h') { length = HH; format += 2; }
        else if (*format == 'h') { length = H; ++format; }
        else if (format[0] == 'l' && format[1] == 'l') { length = LL; format += 2; }
        else if (*format == 'l') { length = L; ++format; }
        else if (*format == 'q') { length = LL; ++format; }
        else if (*format == 'j') { length = J; ++format; }
        else if (*format == 'z') { length = Z; ++format; }
        else if (*format == 't') { length = T; ++format; }
        else if (*format == 'L') { length = LD; ++format; }
        char conversion = *format;
        if (!conversion) return EINVAL;
        ++format;
        if (strchr("DOU", conversion)) {
            if (length != NONE) return EINVAL;
            length = L;
            conversion = conversion == 'D' ? 'd' : conversion == 'O' ? 'o' : 'u';
        }
        unsigned scalar = 0, unit = 1;
        int string = conversion == 's' || conversion == '[';
        const char *modifier = "";
        const char *set = NULL;
        size_t set_size = 0;
        if (strchr("diuoxXn", conversion)) {
            if (length == LD || (conversion == 'n' && width)) return EINVAL;
            scalar = length == HH ? 1 : length == H ? 2 : length == LL || length == J ? 8 : 4;
            modifier = scalar == 1 ? "hh" : scalar == 2 ? "h" : scalar == 8 ? "ll" : "";
        } else if (strchr("aAeEfFgG", conversion)) {
            if (length != NONE && length != L && length != LD) return EINVAL;
            scalar = length == NONE ? 4 : 8;
            modifier = scalar == 8 ? "l" : "";
        } else if (conversion == 'p') {
            if (length != NONE) return EINVAL;
            /* Source %p parses a hexadecimal uintmax_t and stores uintptr32. */
            conversion = 'x'; scalar = 4;
        } else if (string || conversion == 'c') {
            if (length != NONE && length != L) return EINVAL;
            unit = length == L ? 4 : 1;
            modifier = unit == 4 ? "l" : "";
            if (conversion == '[') {
                set = format;
                if (*format == '^') ++format;
                if (*format == ']') ++format;
                while (*format && *format != ']') ++format;
                if (!*format) return EINVAL;
                ++format; set_size = (size_t)(format - set);
            }
        } else return ENOTSUP; /* Includes %m and positional selectors. */
        struct sr_scan_arg *arg = &plan->args[plan->count++];
        arg->before = arg->after = -1;
        arg->unit = unit;
        if (!suppress) {
            if (incoming) {
                arg->guest = sr_hle_cursor_u32(incoming);
                if (incoming->frame->status) return EFAULT;
            } else {
                union sr_vararg_value value;
                if ((error = sr_va32_next(&cursor, SR_VARARG_POINTER, &value))) return error;
                arg->guest = value.u32;
            }
            if (!arg->guest) return EFAULT;
        }
        unsigned native_width = width;
        if (!scalar) {
            if (conversion == 'c' && !native_width) native_width = 1;
            if (string && !width) {
                size_t longest = incoming && input_bytes < limit/unit ? input_bytes*unit : limit;
                unsigned capacity = suppress ? (unsigned)longest : sr_scan_capacity(frame, arg->guest, longest);
                size_t available = source_bytes < limit - unit ? limit - source_bytes - unit : 0;
                if (!suppress && capacity > available) capacity = (unsigned)available;
                if (capacity < unit) return EFAULT;
                native_width = capacity/unit;
                arg->guarded = 1;
                arg->limit = native_width;
                arg->bytes = suppress ? 0 : native_width*unit;
                arg->extent = suppress ? 0 : (native_width + 1)*unit;
            } else {
                uint64_t bytes = ((uint64_t)native_width + (string ? 1 : 0))*unit;
                if (bytes > MARSHAL_GRAPH_LIMIT) return EOVERFLOW;
                arg->bytes = arg->extent = suppress ? 0 : (unsigned)bytes;
            }
        } else arg->bytes = arg->extent = suppress ? 0 : scalar;
        if (arg->bytes && (!sr_hle_window_valid(frame->window, arg->guest, arg->bytes, false) ||
                          !sr_hle_window_valid(frame->window, arg->guest, arg->bytes, true))) return EFAULT;
        if (arg->guarded) {
            /* Place the progress marker after the conversion's implicit white
             * space skip. Its byte budget is deliberately conservative for
             * multibyte input, so storage exhaustion cannot look like success. */
            if ((error = sr_printf_bytes(&plan->text, conversion == 's' ? " %n" : "%n",
                                         conversion == 's' ? 3 : 2))) return error;
        }
        if ((error = sr_printf_bytes(&plan->text, suppress ? "%*" : "%", suppress ? 2 : 1))) return error;
        if (native_width) {
            char digits[24];
            int count = snprintf(digits, sizeof(digits), "%u", native_width);
            if ((error = sr_printf_bytes(&plan->text, digits, (size_t)count))) return error;
        }
        if ((error = sr_printf_bytes(&plan->text, modifier, strlen(modifier)))) return error;
        if ((error = sr_printf_bytes(&plan->text, &conversion, 1))) return error;
        if (set && (error = sr_printf_bytes(&plan->text, set, set_size))) return error;
        if (arg->guarded && (error = sr_printf_bytes(&plan->text, "%n", 2))) return error;
    }
    return 0;
}

static int sr_scan_block_compare(const void *a, const void *b) {
    const struct sr_scan_block *left = a, *right = b;
    return (left->low > right->low) - (left->low < right->low);
}
static void *sr_scan_pointer(struct sr_scan_plan *plan, uint32_t guest) {
    for (unsigned i = 0; i < plan->block_count; ++i) {
        struct sr_scan_block *block = &plan->blocks[i];
        if (guest >= block->low && guest < block->high) return block->data + (guest - block->low);
    }
    return NULL;
}

static int sr_scan_storage(struct sr_scan_plan *plan, struct sr_marshal_frame *frame,
                            size_t budget, size_t limit) {
    for (unsigned i = 0; i < plan->count; ++i) {
        struct sr_scan_arg *arg = &plan->args[i];
        if (arg->bytes) plan->blocks[plan->block_count++] = (struct sr_scan_block){
            .low = arg->guest, .high = (uint64_t)arg->guest + arg->extent};
    }
    qsort(plan->blocks, plan->block_count, sizeof(*plan->blocks), sr_scan_block_compare);
    unsigned merged = 0;
    for (unsigned i = 0; i < plan->block_count; ++i) {
        struct sr_scan_block block = plan->blocks[i];
        if (merged && block.low <= plan->blocks[merged - 1].high) {
            if (block.high > plan->blocks[merged - 1].high) plan->blocks[merged - 1].high = block.high;
        } else plan->blocks[merged++] = block;
    }
    plan->block_count = merged;
    for (unsigned i = 0; i < merged; ++i) {
        struct sr_scan_block *block = &plan->blocks[i];
        size_t bytes = (size_t)(block->high - block->low);
        if (bytes > limit || budget > limit - bytes) return EOVERFLOW;
        budget += bytes;
        block->allocation = calloc(1, bytes + 16);
        if (!block->allocation) return ENOMEM;
        block->data = block->allocation + (block->low & 15);
    }
    /* Copy only admitted bytes; guard elements may lie outside the window. */
    for (unsigned i = 0; i < plan->count; ++i) {
        struct sr_scan_arg *arg = &plan->args[i];
        if (arg->bytes) memcpy(sr_scan_pointer(plan, arg->guest), frame->window + arg->guest, arg->bytes);
    }
    return 0;
}

struct sr_scan_string { const char *input, *format; };

static int sr_scan_consume_string(void *opaque, va_list arguments) {
    struct sr_scan_string *scan = opaque;
    return vsscanf(scan->input, scan->format, arguments);
}

static void dispatch_scan(struct sr_marshal_frame *frame, unsigned operation,
                          struct sr_hle_cursor *incoming) {
    if (!frame || frame->status) return;
    const int saved = errno;
    struct sr_scan_plan plan = {0};
    char *source = NULL, *input = NULL;
    uint8_t *packet = NULL;
    FILE *file = NULL, *lent = NULL;
    struct file_view *view = NULL;
    int error = 0, old_locking = -1;
    if (!frame->window || frame->window != sr_rt_window_base()) { fail(frame, SR_TRAP_WINDOW_RANGE); return; }
    const uint32_t file_guest = incoming ? 0 : frame->core[0];
    const int guest_owned = !incoming && sr_marshal_file_guest_owned(frame, file_guest);
    size_t budget = 0, input_bytes = 0;
    if (incoming) {
        if (!frame->core[0]) { error = EFAULT; goto cleanup; }
        error = sr_printf_string(frame, frame->core[0], -1, 1, &input_bytes, (void **)&input);
        if (error) goto cleanup;
    } else if (!guest_owned) {
        file = resolve_file(frame, file_guest, &view);
        if (frame->status) goto cleanup;
    }
    if (!frame->core[1]) { error = EFAULT; goto cleanup; }
    if ((error = sr_printf_string(frame, frame->core[1], -1, 1, &budget, (void **)&source))) goto cleanup;
    plan.args = calloc(MARSHAL_GRAPH_ITEMS, sizeof(*plan.args));
    plan.blocks = calloc(MARSHAL_GRAPH_ITEMS, sizeof(*plan.blocks));
    if (!plan.args || !plan.blocks) { error = ENOMEM; goto cleanup; }
    if ((error = sr_scan_parse(&plan, frame, source, input_bytes, incoming))) goto cleanup;
    int ignored;
    if (!libc_errno_begin(frame, &ignored)) goto cleanup;
    const uint64_t errno_at = frame->context->errno_slot_address;
    for (unsigned i = 0; i < plan.count; ++i) {
        struct sr_scan_arg *arg = &plan.args[i];
        if (socket_spans_overlap(arg->guest, arg->bytes, (uint32_t)errno_at, 4) ||
            (file_guest != 0 && file_guest < SR_MARSHAL_HANDLE_MAGIC &&
             socket_spans_overlap(arg->guest, arg->bytes, file_guest, SR_MARSHAL_FILE_BYTES))) {
            error = EFAULT; goto cleanup;
        }
    }
    if ((error = sr_scan_storage(&plan, frame, budget,
                                 incoming ? MARSHAL_TEXT_LIMIT : MARSHAL_GRAPH_LIMIT))) goto cleanup;
    packet = malloc(plan.count ? plan.count*24 : 16);
    if (!packet) { error = ENOMEM; goto cleanup; }
    struct sr_va64_builder builder;
    if ((error = sr_va64_init(&builder, packet, plan.count*24))) goto cleanup;
    for (unsigned i = 0; i < plan.count; ++i) {
        struct sr_scan_arg *arg = &plan.args[i];
        union sr_vararg_value value;
        if (arg->guarded) {
            value.pointer = &arg->before;
            if ((error = sr_va64_push(&builder, SR_VARARG_POINTER, &value))) goto cleanup;
        }
        if (arg->bytes) {
            value.pointer = sr_scan_pointer(&plan, arg->guest);
            if ((error = sr_va64_push(&builder, SR_VARARG_POINTER, &value))) goto cleanup;
        }
        if (arg->guarded) {
            value.pointer = &arg->after;
            if ((error = sr_va64_push(&builder, SR_VARARG_POINTER, &value))) goto cleanup;
        }
    }
    /* Allocations and symbol lookup precede the final errno seed. */
    const char *format = plan.text.format ? plan.text.format : "";
    struct sr_scan_string scan = {.input = input, .format = format};
    if (guest_owned) {
        if (!libc_errno_begin(frame, &ignored)) goto cleanup;
        file = lent = sr_marshal_file_lend(frame, file_guest);
        if (frame->status) goto cleanup;
        if (file == NULL) {
            sr_rt_marshal_sync_errno(frame, errno);
            frame->result[0] = UINT32_MAX; frame->result[1] = 0;
            goto cleanup;
        }
    }
    struct sr_printf_call call = {.file = file, .format = format};
    if (!incoming) {
        call.provider = operation == SR_MARSHAL_OP_VFSCANF ?
            sr_hle_import_target("vfscanf", (void *)&vfscanf) :
            sr_hle_import_target("__svfscanf", (void *)&vfscanf);
        if (operation == SR_MARSHAL_OP_SVFSCANF) old_locking = __fsetlocking(file, FSETLOCKING_BYCALLER);
    }
    if (!libc_errno_begin(frame, &ignored)) goto cleanup;
    int result = incoming ? sr_va64_call(&builder, sr_scan_consume_string, &scan) :
                            sr_va64_call(&builder, sr_printf_consume, &call);
    int result_errno = errno;
    if (lent != NULL) {
        (void)sr_marshal_file_return(frame, file_guest, lent);
        file = lent = NULL; old_locking = -1;
    }
    if (frame->window != sr_rt_window_base() || !frame->context ||
        frame->context->errno_slot_address != errno_at ||
        !sr_hle_window_valid(frame->window, (uint32_t)errno_at, 4, true)) { error = EFAULT; goto cleanup; }
    for (unsigned i = 0; i < plan.count; ++i) {
        struct sr_scan_arg *arg = &plan.args[i];
        if (arg->guarded && arg->after >= 0 && arg->before >= 0 &&
            (unsigned)(arg->after - arg->before) >= arg->limit) { error = EOVERFLOW; goto cleanup; }
        if (arg->bytes && (!sr_hle_window_valid(frame->window, arg->guest, arg->bytes, false) ||
                          !sr_hle_window_valid(frame->window, arg->guest, arg->bytes, true))) { error = EFAULT; goto cleanup; }
    }
    if (!incoming) sr_marshal_file_refresh_view(frame, file_guest, view);
    if (!frame->status) {
        for (unsigned i = 0; i < plan.count; ++i) {
            struct sr_scan_arg *arg = &plan.args[i];
            if (arg->bytes) memcpy(frame->window + arg->guest, sr_scan_pointer(&plan, arg->guest), arg->bytes);
        }
        sr_rt_marshal_sync_errno(frame, result_errno);
        frame->result[0] = (uint32_t)result; frame->result[1] = 0;
    }
cleanup:
    if (old_locking >= 0) __fsetlocking(file, old_locking);
    if (lent != NULL) (void)sr_marshal_file_return(frame, file_guest, lent);
    if (error == ENOMEM && !frame->status) {
        int ignored;
        if (libc_errno_begin(frame, &ignored)) {
            sr_rt_marshal_sync_errno(frame, ENOMEM);
            frame->result[0] = UINT32_MAX; frame->result[1] = 0;
        }
    } else if (error) fail(frame, error == EFAULT ? SR_TRAP_WINDOW_RANGE : SR_TRAP_IMPORT_UNIMPLEMENTED);
    if (plan.blocks) for (unsigned i = 0; i < plan.block_count; ++i) free(plan.blocks[i].allocation);
    free(plan.blocks); free(plan.args); free(plan.text.format); free(source); free(packet); free(input);
    errno = saved;
}

static void dispatch_vfscanf(struct sr_marshal_frame *frame, unsigned operation) {
    dispatch_scan(frame, operation, NULL);
}

void sr_rt_marshal_scan_string(struct sr_hle_frame *hle) {
    struct sr_marshal_frame frame;
    memcpy(&frame, hle, sizeof(frame));
    struct sr_hle_cursor incoming = {.frame = hle, .word = 2};
    dispatch_scan(&frame, 0, &incoming);
    if (hle->status == 0) memcpy(hle, &frame, sizeof(frame));
}
