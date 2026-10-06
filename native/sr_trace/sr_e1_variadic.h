#ifndef ARMPORT_SR_E1_VARIADIC_H
#define ARMPORT_SR_E1_VARIADIC_H
#include "sr_e1_trace_internal.h"
#include "sr_e1_observe.h"
#include <stdlib.h>
#include <string.h>

/* Shared ARM32 AAPCS layout, not an API executor. No symbol/PC/product tests.
   Dynamic pointees use the ordinary E1 coordinates/digests/payload stream.
   Positional formats, %n, allocated scanf strings, wide strings and extended
   floating types reject explicitly rather than recording incomplete evidence. */
struct sr_e1_variadic_buffer {
    uint8_t word, phase, string, ordinal;
    uint32_t limit;
    uint8_t partial_character;
};
struct sr_e1_variadic_layout {
    uint32_t used_mask, pointer_mask;
    uint8_t count;
    struct sr_e1_variadic_buffer buffers[SR_E1_MAX_BUFFERS];
};
typedef int (*sr_e1_word_reader)(void *, unsigned, uint32_t *);
struct sr_e1_frame_words { const uint32_t *core; const void *stack; };
static inline int sr_e1_read_frame_word(void *opaque, unsigned word, uint32_t *out) {
    const struct sr_e1_frame_words *f = opaque;
    if (!f || !out || word >= 32) return 0;
    if (word < 4) { *out = f->core[word]; return 1; }
    uintptr_t base = (uintptr_t)f->stack, offset = 4u * (word - 4);
    return base && base <= UINTPTR_MAX - offset - 4 &&
        sr_e1_observe_copy(out, (const void *)(base + offset), 4);
}
static inline int sr_e1_format_word(sr_e1_word_reader read, void *opaque,
    unsigned *word, unsigned width, uint32_t words[24], struct sr_e1_variadic_layout *out) {
    if (width == 2) *word = (*word + 1u) & ~1u;
    if (*word > 24u - width) return 0;
    for (unsigned i = 0; i < width; ++i) {
        if (!read(opaque, *word + i, &words[*word + i])) return 0;
        out->used_mask |= 1u << (*word + i);
    }
    return 1;
}
static inline int sr_e1_format_number(const char **at, uint32_t *value) {
    *value = 0;
    while (**at >= '0' && **at <= '9') {
        unsigned digit = (unsigned)(*(*at)++ - '0');
        if (*value > (SR_E1_MAX_BUFFER_BYTES - digit) / 10u) return 0;
        *value = *value * 10u + digit;
    }
    return 1;
}
static inline int sr_e1_format_layout(const char *format, unsigned mode, unsigned first,
    sr_e1_word_reader read, void *opaque, uint32_t words[24], struct sr_e1_variadic_layout *out) {
    if (!format || (mode != 1 && mode != 2) || first > 24 || !read || !words || !out) return 0;
    memset(out, 0, sizeof(*out));
    unsigned word = first, assigned = 0;
    for (const char *at = format; *at;) {
        if (*at++ != '%') continue;
        if (*at == '%') { ++at; continue; }
        unsigned suppressed = 0;
        uint32_t width = 0, precision = UINT32_MAX;
        if (mode == 1) {
            while (*at && strchr("-+ #0'", *at)) ++at;
            if (*at == '*') {
                if (!sr_e1_format_word(read, opaque, &word, 1, words, out)) return 0;
                ++word; ++at;
            } else if (!sr_e1_format_number(&at, &width)) return 0;
            if (*at == '.') {
                ++at;
                if (*at == '*') {
                    if (!sr_e1_format_word(read, opaque, &word, 1, words, out)) return 0;
                    precision = (int32_t)words[word] < 0 ? UINT32_MAX : words[word];
                    ++word; ++at;
                } else if (!sr_e1_format_number(&at, &precision)) return 0;
            }
        } else {
            if (*at == '*') { suppressed = 1; ++at; }
            if (!sr_e1_format_number(&at, &width)) return 0;
        }
        enum { D, HH, H, L, LL } length = D;
        if (*at == 'h') { ++at; length = H; if (*at == 'h') { ++at; length = HH; } }
        else if (*at == 'l') { ++at; length = L; if (*at == 'l') { ++at; length = LL; } }
        else if (*at == 'j') { ++at; length = LL; }
        else if (*at == 'z' || *at == 't') { ++at; length = L; }
        char conversion = *at;
        if (!conversion || !strchr(mode == 1 ? "diuoxXcspfeEgGaAF" : "diuoxXpcsfFeEgGaA[", conversion)) return 0;
        ++at;
        if (conversion == '[') {
            if (*at == '^') ++at;
            if (*at == ']') ++at;
            while (*at && *at != ']') ++at;
            if (*at++ != ']') return 0;
        }
        unsigned floating = strchr("fFeEgGaA", conversion) != NULL;
        unsigned string = conversion == 's' || conversion == '[';
        if ((string || conversion == 'c' || conversion == 'p') && length != D) return 0;
        if (floating && (mode == 1 ? length != D && length != L : length != D && length != L)) return 0;
        if (suppressed) continue;
        unsigned size = mode == 1 && (floating || length == LL) ? 2 : 1;
        if (!sr_e1_format_word(read, opaque, &word, size, words, out)) return 0;
        if (string || (mode == 1 && conversion == 'p') || mode == 2) out->pointer_mask |= 1u << word;
        if ((mode == 1 && string) || mode == 2) {
            if (out->count == SR_E1_MAX_BUFFERS || assigned == 255) return 0;
            struct sr_e1_variadic_buffer *b = &out->buffers[out->count++];
            b->word = word; b->phase = mode; b->string = string;
            b->partial_character = mode == 2 && conversion == 'c' && width > 1;
            b->ordinal = mode == 2 ? ++assigned : 0;
            b->limit = mode == 1 ? precision : string ? (width ? width : SR_E1_MAX_BUFFER_BYTES - 1) :
                conversion == 'c' ? (width ? width : 1) : floating ? (length == L ? 8 : 4) :
                length == LL ? 8 : length == HH ? 1 : length == H ? 2 : 4;
        }
        word += size;
    }
    return 1;
}
static inline int sr_e1_variadic_argument(const struct sr_e1_meta *m, unsigned word, unsigned *argument) {
    for (unsigned i = 0; i < m->argument_count; ++i)
        if (m->argument_word[i] == word && m->argument_width[i] == 1) { *argument = i; return 1; }
    return 0;
}
static inline int sr_e1_variadic_extent(const struct sr_e1_variadic_buffer *b,
    const void *pointer, int32_t result, uint32_t *length) {
    if (!b || !length) return 0;
    if (b->phase == 2 && (result < 0 || (unsigned)result < b->ordinal)) {
        /* Assignment counts cannot prove that a short multi-character %c
           did not write bytes. Preserve a REJECTED prefix, never publish an
           incomplete zero-length success or dereference a failed output. */
        *length = 0; return !b->partial_character;
    }
    if (!b->string) { *length = b->limit; return 1; }
    if (!pointer && b->phase == 1) { *length = 0; return 1; }
    if (b->phase == 1)
        return sr_e1_observe_string(pointer, 1, b->limit == UINT32_MAX ? SR_E1_MAX_BUFFER_BYTES : b->limit,
            b->limit == UINT32_MAX, length);
    if (!pointer || b->limit >= SR_E1_MAX_BUFFER_BYTES ||
        !sr_e1_observe_string(pointer, 1, b->limit + 1, true, length)) return 0;
    ++*length; return 1; /* scanf strings write their terminator. */
}
static inline int sr_e1_variadic_collect(const struct sr_e1_meta *m,
    sr_e1_word_reader read, void *opaque, const uint8_t *window,
    uint32_t words[24], struct sr_e1_variadic_layout *layout) {
    if (!m || !read || !words || !layout || m->format_argument >= m->argument_count ||
        m->argument_count > SR_E1_MAX_ARGS || m->variadic_word > 24 ||
        m->argument_width[m->format_argument] != 1 ||
        m->argument_word[m->format_argument] >= m->variadic_word) return 0;
    memset(words, 0, 24 * sizeof(*words)); memset(layout, 0, sizeof(*layout));
    for (unsigned a = 0; a < m->argument_count; ++a) {
        unsigned start = m->argument_word[a], width = m->argument_width[a];
        if (start >= m->variadic_word) continue;
        if (!width || width > 2 || start + width > m->variadic_word) return 0;
        for (unsigned i = 0; i < width; ++i)
            if (!read(opaque, start + i, &words[start + i])) return 0;
    }
    uint32_t address = words[m->argument_word[m->format_argument]], length;
    const void *source = !address ? NULL : window ? window + address : (const void *)(uintptr_t)address;
    if (!source || !sr_e1_observe_string(source, 1, SR_E1_MAX_BUFFER_BYTES, true, &length)) return 0;
    ++length; /* The observer reports content bytes, excluding NUL. */
    char *format = malloc(length);
    if (!format) return 0;
    int ok = sr_e1_observe_copy(format, source, length) && format[length - 1] == 0 &&
        sr_e1_format_layout(format, m->variadic_mode, m->variadic_word, read, opaque, words, layout) &&
        layout->count + m->buffer_count <= SR_E1_MAX_BUFFERS;
    for (unsigned i = 0; ok && i < layout->count; ++i) {
        unsigned argument;
        ok = sr_e1_variadic_argument(m, layout->buffers[i].word, &argument);
    }
    free(format);
    if (!ok) memset(layout, 0, sizeof(*layout));
    return ok;
}
#endif
