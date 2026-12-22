/* Shared HLE and stream formatting, included after the marshal span and
 * errno helpers. Native formats consume converted arguments in use
 * order, so positional pointers can have distinct %s and %p representations. */
#include "sr_marshal_varargs.h"
#include <ctype.h>

enum sr_printf_role { SR_PRINTF_VALUE, SR_PRINTF_STRING, SR_PRINTF_WIDE, SR_PRINTF_ADDRESS };
struct sr_printf_arg { int present; enum sr_vararg_type type; union sr_vararg_value value; };
struct sr_printf_use {
    unsigned argument, precision_argument;
    int precision;
    enum sr_printf_role role;
    void *owned;
};
struct sr_printf_plan {
    char *format;
    size_t length, capacity;
    struct sr_printf_arg *arguments;
    struct sr_printf_use *uses;
    unsigned count, used, next, mode;
};

static int sr_printf_bytes(struct sr_printf_plan *plan, const char *bytes, size_t size) {
    if (size >= MARSHAL_TEXT_LIMIT || plan->length > MARSHAL_TEXT_LIMIT - 1 - size)
        return EOVERFLOW;
    size_t need = plan->length + size + 1;
    if (need > plan->capacity) {
        size_t capacity = plan->capacity ? plan->capacity : 128;
        while (capacity < need) {
            if (capacity >= MARSHAL_TEXT_LIMIT/2) { capacity = MARSHAL_TEXT_LIMIT; break; }
            capacity *= 2;
        }
        char *grown = realloc(plan->format, capacity);
        if (!grown) return ENOMEM;
        plan->format = grown;
        plan->capacity = capacity;
    }
    memcpy(plan->format + plan->length, bytes, size);
    plan->length += size;
    plan->format[plan->length] = 0;
    return 0;
}

static int sr_printf_number(const char **at, unsigned *number) {
    unsigned value = 0;
    while (isdigit((unsigned char)**at)) {
        unsigned digit = (unsigned)(*(*at)++ - '0');
        if (value > ((unsigned)INT_MAX - digit)/10) return EOVERFLOW;
        value = value*10 + digit;
    }
    *number = value;
    return 0;
}

static int sr_printf_argument(struct sr_printf_plan *plan, unsigned selector,
                               enum sr_vararg_type type, unsigned *index) {
    unsigned mode = selector ? 2 : 1;
    if (plan->mode && plan->mode != mode) return EINVAL;
    plan->mode = mode;
    unsigned argument = selector ? selector : ++plan->next;
    if (!argument || argument > MARSHAL_GRAPH_ITEMS || plan->used == MARSHAL_GRAPH_ITEMS)
        return EOVERFLOW;
    struct sr_printf_arg *entry = &plan->arguments[argument - 1];
    if (entry->present && entry->type != type) return EINVAL;
    entry->present = 1;
    entry->type = type;
    if (argument > plan->count) plan->count = argument;
    *index = argument - 1;
    return 0;
}

static int sr_printf_use(struct sr_printf_plan *plan, unsigned selector,
                         enum sr_vararg_type type, enum sr_printf_role role,
                         int precision, unsigned precision_argument, unsigned *index) {
    unsigned argument;
    int error = sr_printf_argument(plan, selector, type, &argument);
    if (error) return error;
    if (index) *index = argument;
    plan->uses[plan->used++] = (struct sr_printf_use){.argument = argument,
        .precision = precision, .precision_argument = precision_argument, .role = role};
    return 0;
}

static int sr_printf_star(struct sr_printf_plan *plan, const char **at, unsigned *index) {
    unsigned selector = 0;
    if (isdigit((unsigned char)**at)) {
        int error = sr_printf_number(at, &selector);
        if (error) return error;
        if (!selector || *(*at)++ != '$') return EINVAL;
    }
    int error = sr_printf_bytes(plan, "*", 1);
    return error ? error : sr_printf_use(plan, selector, SR_VARARG_U32,
                                        SR_PRINTF_VALUE, -1, 0, index);
}

static int sr_printf_parse(struct sr_printf_plan *plan, const char *format) {
    while (*format) {
        const char *literal = format;
        while (*format && *format != '%') ++format;
        int error = sr_printf_bytes(plan, literal, (size_t)(format - literal));
        if (error) return error;
        if (!*format) break;
        ++format;
        if (*format == '%') {
            ++format;
            if ((error = sr_printf_bytes(plan, "%%", 2))) return error;
            continue;
        }
        unsigned selector = 0;
        if (isdigit((unsigned char)*format)) {
            const char *end = format;
            unsigned possible;
            if ((error = sr_printf_number(&end, &possible))) return error;
            if (*end == '$') {
                if (!possible) return EINVAL;
                selector = possible;
                format = end + 1;
            }
        }
        if ((error = sr_printf_bytes(plan, "%", 1))) return error;
        while (*format && strchr("-+ #0'", *format)) {
            /* The retained Bionic formatter explicitly ignores grouping. */
            if (*format != '\'' && (error = sr_printf_bytes(plan, format, 1))) return error;
            ++format;
        }
        if (*format == '*') {
            ++format;
            if ((error = sr_printf_star(plan, &format, NULL))) return error;
        } else {
            const char *start = format;
            unsigned width;
            if ((error = sr_printf_number(&format, &width))) return error;
            if ((error = sr_printf_bytes(plan, start, (size_t)(format - start)))) return error;
        }
        int precision = -1;
        unsigned precision_argument = 0;
        if (*format == '.') {
            ++format;
            if ((error = sr_printf_bytes(plan, ".", 1))) return error;
            if (*format == '*') {
                ++format;
                unsigned index;
                if ((error = sr_printf_star(plan, &format, &index))) return error;
                precision_argument = index + 1;
            } else {
                const char *start = format;
                unsigned number;
                if ((error = sr_printf_number(&format, &number))) return error;
                precision = (int)number;
                if ((error = sr_printf_bytes(plan, start, (size_t)(format - start)))) return error;
            }
        }
        enum { DEFAULT, HH, H, L, LL, J, Z, T, BIG_L } length = DEFAULT;
        if (format[0] == 'h' && format[1] == 'h') { length = HH; format += 2; }
        else if (*format == 'h') { length = H; ++format; }
        else if (format[0] == 'l' && format[1] == 'l') { length = LL; format += 2; }
        else if (*format == 'l') { length = L; ++format; }
        else if (*format == 'q') { length = LL; ++format; }
        else if (*format == 'j') { length = J; ++format; }
        else if (*format == 'z') { length = Z; ++format; }
        else if (*format == 't') { length = T; ++format; }
        else if (*format == 'L') { length = BIG_L; ++format; }
        char conversion = *format;
        if (!conversion) return EINVAL;
        ++format;
        if (strchr("DOU", conversion)) {
            if (length != DEFAULT) return EINVAL;
            length = L;
            conversion = conversion == 'D' ? 'd' : conversion == 'O' ? 'o' : 'u';
        }
        enum sr_vararg_type type;
        enum sr_printf_role role = SR_PRINTF_VALUE;
        const char *modifier = "";
        if (strchr("diuoxX", conversion)) {
            if (length == BIG_L) return EINVAL;
            type = length == LL || length == J ? SR_VARARG_U64 : SR_VARARG_U32;
            modifier = length == HH ? "hh" : length == H ? "h" :
                       type == SR_VARARG_U64 ? "ll" : "";
        } else if (strchr("aAeEfFgG", conversion)) {
            if (length != DEFAULT && length != L && length != BIG_L) return EINVAL;
            /* ARM32 long double is double, including default %La precision. */
            type = SR_VARARG_DOUBLE;
        } else if (conversion == 'c' || conversion == 's') {
            if (length != DEFAULT && length != L) return EINVAL;
            modifier = length == L ? "l" : "";
            type = conversion == 'c' ? SR_VARARG_U32 : SR_VARARG_POINTER;
            if (conversion == 's') role = length == L ? SR_PRINTF_WIDE : SR_PRINTF_STRING;
        } else if (conversion == 'p' && length == DEFAULT) {
            type = SR_VARARG_POINTER;
            role = SR_PRINTF_ADDRESS;
        } else {
            /* Includes %n, disabled by the actual Bionic source local.h. */
            return ENOTSUP;
        }
        if ((error = sr_printf_bytes(plan, modifier, strlen(modifier)))) return error;
        if ((error = sr_printf_bytes(plan, &conversion, 1))) return error;
        if ((error = sr_printf_use(plan, selector, type, role, precision,
                                    precision_argument, NULL))) return error;
    }
    for (unsigned i = 0; i < plan->count; ++i)
        if (!plan->arguments[i].present) return EINVAL;
    return 0;
}

static int sr_printf_readable(void *opaque, uint32_t guest, uint32_t size) {
    struct sr_marshal_frame *frame = opaque;
    return sr_hle_window_valid(frame->window, guest, size, false);
}

/* Precision bounds reads even without a terminating NUL. A precision of zero
 * never touches the pointee. For wide strings, at most precision wchar values
 * can contribute precision bytes; the native formatter enforces the byte limit. */
static int sr_printf_string(struct sr_marshal_frame *frame, uint32_t guest, int precision,
                            unsigned unit, size_t *budget, void **result) {
    *result = NULL;
    if (!guest) return 0;
    const size_t limit = MARSHAL_TEXT_LIMIT/unit;
    size_t cap = precision >= 0 && (unsigned)precision < limit ? (unsigned)precision : limit;
    size_t count = 0;
    size_t multibyte_bytes = 0;
    mbstate_t multibyte_state = {0};
    int terminated = 0, precision_stop = 0;
    for (; count < cap; ++count) {
        uint64_t at = (uint64_t)guest + count*unit;
        if (at + unit > (UINT64_C(1) << 32) ||
            !sr_hle_window_valid(frame->window, (uint32_t)at, unit, false)) return EFAULT;
        uint32_t value = 0;
        memcpy(&value, frame->window + at, unit);
        if (!value) { terminated = 1; break; }
        if (unit == 4 && precision >= 0) {
            char encoded[MB_LEN_MAX];
            size_t size = wcrtomb(encoded, (wchar_t)value, &multibyte_state);
            /* Retain this value for the provider's encoding/error behavior,
             * but do not read another wchar after the byte precision ends. */
            if (size == (size_t)-1 || size >= (size_t)precision - multibyte_bytes) {
                ++count; precision_stop = 1; break;
            }
            multibyte_bytes += size;
        }
    }
    if (!terminated && !precision_stop && (precision < 0 || (unsigned)precision > cap)) return EOVERFLOW;
    size_t bytes = (count + 1)*unit;
    if (bytes > MARSHAL_TEXT_LIMIT || *budget > MARSHAL_TEXT_LIMIT - bytes) return EOVERFLOW;
    void *copy = malloc(bytes);
    if (!copy) return ENOMEM;
    if (count && !sr_hle_window_valid(frame->window, guest, (uint32_t)(count*unit), false)) {
        free(copy); return EFAULT;
    }
    if (count) memcpy(copy, frame->window + guest, count*unit);
    memset((uint8_t *)copy + count*unit, 0, unit);
    *budget += bytes;
    *result = copy;
    return 0;
}

struct sr_printf_call {
    FILE *file;
    const char *format;
    int (*provider)(FILE *, const char *, va_list);
};
static int sr_printf_consume(void *opaque, va_list arguments) {
    struct sr_printf_call *call = opaque;
    return call->provider(call->file, call->format, arguments);
}

struct sr_printf_prepared {
    struct sr_printf_plan plan;
    char *source;
    uint8_t *packet;
    struct sr_va64_builder builder;
};

static void sr_printf_free(struct sr_printf_prepared *prepared) {
    struct sr_printf_plan *plan = &prepared->plan;
    if (plan->uses)
        for (unsigned i = 0; i < plan->used; ++i) free(plan->uses[i].owned);
    free(prepared->packet);
    free(plan->arguments);
    free(plan->uses);
    free(plan->format);
    free(prepared->source);
}

static int sr_printf_prepare(struct sr_marshal_frame *frame, uint32_t format_guest,
                             uint32_t va_guest, struct sr_hle_cursor *incoming,
                             bool hle, struct sr_printf_prepared *prepared) {
    if (!format_guest) return EFAULT;
    struct sr_printf_plan *plan = &prepared->plan;
    int error;
    size_t budget = 0;
    error = sr_printf_string(frame, format_guest, -1, 1, &budget, (void **)&prepared->source);
    if (error) return error;
    plan->arguments = calloc(MARSHAL_GRAPH_ITEMS, sizeof(*plan->arguments));
    plan->uses = calloc(MARSHAL_GRAPH_ITEMS, sizeof(*plan->uses));
    if (!plan->arguments || !plan->uses) return ENOMEM;
    if ((error = sr_printf_parse(plan, prepared->source))) return error;
    struct sr_va32_cursor cursor = {.window = frame->window, .next = va_guest,
                                   .opaque = frame, .readable = sr_printf_readable};
    for (unsigned i = 0; i < plan->count; ++i) {
        struct sr_printf_arg *argument = &plan->arguments[i];
        if (incoming) {
            if (argument->type == SR_VARARG_U64) {
                argument->value.u64 = sr_hle_cursor_u64(incoming);
            } else if (argument->type == SR_VARARG_DOUBLE) {
                uint64_t bits = sr_hle_cursor_u64(incoming);
                memcpy(&argument->value.real, &bits, sizeof(bits));
            } else {
                argument->value.u32 = sr_hle_cursor_u32(incoming);
            }
            error = incoming->frame->status ? EFAULT : 0;
        } else {
            error = sr_va32_next(&cursor, argument->type, &argument->value);
        }
        if (error) return error;
    }
    prepared->packet = malloc(plan->used ? plan->used*8 : 16);
    if (!prepared->packet) return ENOMEM;
    if ((error = sr_va64_init(&prepared->builder, prepared->packet, plan->used*8))) return error;
    for (unsigned i = 0; i < plan->used; ++i) {
        struct sr_printf_use *use = &plan->uses[i];
        struct sr_printf_arg *argument = &plan->arguments[use->argument];
        union sr_vararg_value value = argument->value;
        if (use->role != SR_PRINTF_VALUE) {
            uint32_t guest = value.u32;
            if (use->role == SR_PRINTF_ADDRESS) value.pointer = (void *)(uintptr_t)guest;
            else {
                int precision = use->precision_argument ?
                    (int32_t)plan->arguments[use->precision_argument - 1].value.u32 : use->precision;
                error = sr_printf_string(frame, guest, precision,
                    use->role == SR_PRINTF_WIDE ? 4 : 1, &budget, &use->owned);
                if (error) return error;
                value.pointer = !guest && hle && use->role == SR_PRINTF_STRING ?
                    (void *)"(null)" : use->owned;
            }
        }
        if ((error = sr_va64_push(&prepared->builder, argument->type, &value))) return error;
    }
    return 0;
}

struct sr_printf_buffer { const char *format; char *data; size_t capacity; };

static int sr_printf_consume_buffer(void *opaque, va_list arguments) {
    struct sr_printf_buffer *buffer = opaque;
    return vsnprintf(buffer->data, buffer->capacity, buffer->format, arguments);
}

int sr_rt_marshal_render_printf(struct sr_hle_frame *hle, uint32_t format_guest,
                                unsigned first_word, uint32_t va_guest,
                                char **output, size_t *length) {
    struct sr_marshal_frame frame;
    memcpy(&frame, hle, sizeof(frame));
    struct sr_hle_cursor incoming = {.frame = hle, .word = first_word};
    struct sr_printf_prepared prepared = {0};
    char local[256];
    struct sr_printf_buffer buffer = {.data = local, .capacity = sizeof(local)};
    int saved = errno;
    int error = sr_printf_prepare(&frame, format_guest, va_guest,
                                   first_word == UINT_MAX ? NULL : &incoming, true, &prepared);
    if (error) goto cleanup;
    buffer.format = prepared.plan.format ? prepared.plan.format : "";
    int size = sr_va64_call(&prepared.builder, sr_printf_consume_buffer, &buffer);
    if (size < 0) { error = EINVAL; goto cleanup; }
    if ((unsigned)size > SR_HLE_STRING_LIMIT) { error = EOVERFLOW; goto cleanup; }
    buffer.capacity = (size_t)size + 1;
    buffer.data = malloc(buffer.capacity);
    if (!buffer.data) { error = ENOMEM; goto cleanup; }
    if ((size_t)size < sizeof(local)) {
        memcpy(buffer.data, local, buffer.capacity);
    } else if (sr_va64_call(&prepared.builder, sr_printf_consume_buffer, &buffer) != size) {
        free(buffer.data);
        error = EINVAL;
        goto cleanup;
    }
    *output = buffer.data;
    *length = (size_t)size;
cleanup:
    sr_printf_free(&prepared);
    errno = saved;
    return error;
}

static void dispatch_vfprintf(struct sr_marshal_frame *frame) {
    if (!frame || frame->status) return;
    const int saved = errno;
    struct sr_printf_prepared prepared = {0};
    int error = 0;
    if (!frame->window || frame->window != sr_rt_window_base()) {
        fail(frame, SR_TRAP_WINDOW_RANGE); return;
    }
    const uint32_t file_guest = frame->core[0];
    struct file_view *view;
    FILE *lent = NULL;
    const int guest_owned = sr_marshal_file_guest_owned(frame, file_guest);
    FILE *file = guest_owned ? NULL : resolve_file(frame, file_guest, &view);
    if (frame->status) goto cleanup;
    error = sr_printf_prepare(frame, frame->core[1], frame->core[2], NULL, false, &prepared);
    if (error) goto cleanup;
    int ignored;
    if (!libc_errno_begin(frame, &ignored)) goto cleanup;
    if (guest_owned) {
        view = NULL;
        file = lent = sr_marshal_file_lend(frame, file_guest);
        if (frame->status) goto cleanup;
        if (file == NULL) {
            sr_rt_marshal_sync_errno(frame, errno);
            frame->result[0] = UINT32_MAX; frame->result[1] = 0;
            goto cleanup;
        }
    }
    const uint64_t errno_at = frame->context->errno_slot_address;
    struct sr_printf_call call = {.file = file, .format = prepared.plan.format ? prepared.plan.format : "",
        .provider = (int (*)(FILE *, const char *, va_list))sr_hle_import_target("vfprintf", (void *)&vfprintf)};
    int result = sr_va64_call(&prepared.builder, sr_printf_consume, &call);
    int result_errno = errno;
    if (lent != NULL) {
        if (sr_marshal_file_return(frame, file_guest, lent) != 0 && result >= 0) {
            result = -1; result_errno = errno;
        }
        lent = NULL;
    }
    if (frame->window != sr_rt_window_base() || !frame->context ||
        frame->context->errno_slot_address != errno_at ||
        !sr_hle_window_valid(frame->window, (uint32_t)errno_at, 4, true)) {
        error = EFAULT; goto cleanup;
    }
    sr_marshal_file_refresh_view(frame, file_guest, view);
    if (!frame->status) {
        sr_rt_marshal_sync_errno(frame, result_errno);
        frame->result[0] = (uint32_t)result;
        frame->result[1] = 0;
    }
cleanup:
    if (error == ENOMEM && !frame->status) {
        int ignored;
        if (libc_errno_begin(frame, &ignored)) {
            sr_rt_marshal_sync_errno(frame, ENOMEM);
            frame->result[0] = UINT32_MAX;
            frame->result[1] = 0;
        }
    } else if (error) fail(frame, error == EFAULT ? SR_TRAP_WINDOW_RANGE : SR_TRAP_IMPORT_UNIMPLEMENTED);
    sr_printf_free(&prepared);
    errno = saved;
}
