/* Finds the game's own texts inside a drawn one, for sr_unity_text.c. */
#include "sr_unity_words.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGIC 0x58545241U /* "ARTX" */
#define STARTS 1024U
#define LONGEST 2048U
/* A drawn text is split where this sum is smallest: few pieces, few strange letters. */
#define PIECE_COST 3U
#define LETTER_COST 8U
#define OTHER_COST 1U

struct entry { const uint16_t *text, *translation; uint16_t length, translated; uint32_t next; };
struct sr_words { uint32_t right_to_left, count, starts[STARTS]; struct entry entries[]; };

static bool is_letter(uint16_t c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= 0xC0 && c < 0x2000 && c != 0xD7 && c != 0xF7)
        || (c >= 0x3041 && c < 0xD800) || (c >= 0xF900 && c < 0xFE00);
}

/* Scripts without spaces between words. */
static bool is_word_alone(uint16_t c) { return c >= 0x3041 && c < 0xAC00; }

static uint32_t start_of(uint16_t first) { return (first * 31U ^ first >> 5) % STARTS; }

struct sr_words *sr_words_open(const char *path) {
    FILE *file = fopen(path, "rbe");
    if (file == NULL) return NULL;
    uint16_t *data = NULL;
    struct sr_words *words = NULL;
    long size;
    uint32_t header[3];
    if (fseek(file, 0, SEEK_END) != 0 || (size = ftell(file)) < (long)sizeof(header) || size > (64L << 20) || fseek(file, 0, SEEK_SET) != 0)
        goto done;
    data = malloc((size_t)size);
    if (data == NULL || fread(data, 1, (size_t)size, file) != (size_t)size) goto done;
    memcpy(header, data, sizeof(header));
    if (header[0] != MAGIC || header[2] == 0 || header[2] > (size_t)size / 4U) goto done;
    words = calloc(1, sizeof(*words) + header[2] * sizeof(struct entry));
    if (words == NULL) goto done;
    words->right_to_left = header[1];
    words->count = header[2];
    const uint16_t *at = data + 6, *end = data + (size_t)size / 2U;
    for (uint32_t i = 0; i < words->count; ++i) {
        struct entry *entry = &words->entries[i];
        if (end - at < 2 || at[0] == 0 || end - at - 2 < (ptrdiff_t)at[0] + at[1]) { free(words); words = NULL; goto done; }
        *entry = (struct entry){at + 2, at + 2 + at[0], at[0], at[1], 0};
        at += 2 + at[0] + at[1];
        uint32_t *start = &words->starts[start_of(entry->text[0])];
        entry->next = *start;
        *start = i + 1;
    }
    data = NULL; /* The entries point into it. */
done:
    free(data);
    fclose(file);
    return words;
}

struct step { uint32_t cost, entry, from; }; /* entry 0: one character that stays */

static size_t append(uint16_t *result, size_t at, size_t space, const uint16_t *text, size_t length) {
    if (length > space - at) return SIZE_MAX;
    memcpy(result + at, text, length * sizeof(*text));
    return at + length;
}

struct piece { const uint16_t *text; size_t length; };

static const uint16_t mirrored[] = u"()[]{}<>«»（）［］｛｝＜＞【】「」『』《》〈〉";

/* The bracket that faces the other way, or NULL. */
static const uint16_t *mirror_of(uint16_t c) {
    for (size_t i = 0; mirrored[i] != 0; ++i)
        if (mirrored[i] == c) return &mirrored[i ^ 1U];
    return NULL;
}

/* How much of a text without translation keeps its order among right-to-left pieces: a number or a name. */
static size_t left_to_right(const uint16_t *text, size_t length) {
    size_t end = 0;
    for (size_t i = 0; i < length && mirror_of(text[i]) == NULL; ++i)
        if (is_letter(text[i]) || (text[i] >= '0' && text[i] <= '9')) end = i + 1;
        else if (i == 0) break;
    return end;
}

/* Appends the pieces of one line; a right-to-left line starts with its last piece. */
static size_t append_line(const struct sr_words *words, const struct piece *pieces, size_t count, uint16_t *result, size_t at, size_t space) {
    for (size_t i = 0; i < count && at != SIZE_MAX; ++i) {
        const struct piece *piece = &pieces[words->right_to_left ? count - 1 - i : i];
        at = append(result, at, space, piece->text, piece->length);
    }
    return at;
}

size_t sr_words_translate(const struct sr_words *words, const uint16_t *text, size_t length, uint16_t *result, size_t space) {
    if (length == 0 || length > LONGEST) return 0;
    struct step *steps = malloc((length + 1) * sizeof(*steps));
    struct piece *pieces = malloc((2 * length + 1) * sizeof(*pieces));
    size_t written = 0;
    if (steps == NULL || pieces == NULL) goto done;
    memset(steps, 0xFF, (length + 1) * sizeof(*steps));
    steps[0].cost = 0;
    size_t letters = 0;
    for (size_t at = 0; at < length; ++at) {
        letters += is_letter(text[at]);
        const uint32_t kept = steps[at].cost + (is_letter(text[at]) ? LETTER_COST : OTHER_COST);
        if (kept < steps[at + 1].cost) steps[at + 1] = (struct step){kept, 0, (uint32_t)at};
        const bool inside = at > 0 && is_letter(text[at]) && is_letter(text[at - 1]) && !is_word_alone(text[at]);
        if (inside) continue;
        for (uint32_t i = words->starts[start_of(text[at])]; i != 0; i = words->entries[i - 1].next) {
            const struct entry *entry = &words->entries[i - 1];
            const size_t end = at + entry->length;
            if (end > length || steps[at].cost + PIECE_COST >= steps[end].cost
                || memcmp(entry->text, text + at, entry->length * sizeof(*text)) != 0) continue;
            if (end < length && is_letter(text[end]) && is_letter(text[end - 1]) && !is_word_alone(text[end])) continue;
            steps[end] = (struct step){steps[at].cost + PIECE_COST, i, (uint32_t)at};
        }
    }
    /* Follow the way back, turning the steps around. */
    size_t found = 0, count = 0, next = length;
    for (size_t at = length; at > 0;) {
        const struct step step = steps[at];
        if (step.entry != 0)
            for (size_t i = step.from; i < at; ++i) found += is_letter(text[i]);
        steps[at].from = (uint32_t)next;
        next = at;
        at = step.from;
    }
    steps[0].from = (uint32_t)next;
    /* A text that is mostly unknown only happens to contain a known word. */
    if (found == 0 || found * 2 < letters) goto done;
    size_t output = 0;
    for (size_t at = 0; at < length && output != SIZE_MAX;) {
        size_t end = steps[at].from;
        const uint32_t used = steps[end].entry;
        const uint16_t *from = used ? words->entries[used - 1].translation : text + at;
        size_t left = used ? words->entries[used - 1].translated : 1;
        if (!used && text[at] != '\n') {
            while (end < length && steps[steps[end].from].entry == 0 && text[end] != '\n') ++end;
            left = end - at;
            if (words->right_to_left) {
                const uint16_t *bracket = mirror_of(text[at]);
                const size_t ordered = left_to_right(from, left);
                if (bracket != NULL) from = bracket;
                left = ordered == 0 ? 1 : ordered;
                end = at + left;
            }
        }
        for (;;) {
            size_t line = 0;
            while (line < left && from[line] != '\n') ++line;
            pieces[count++] = (struct piece){from, line};
            if (line == left) break;
            output = append_line(words, pieces, count, result, output, space);
            if (output != SIZE_MAX) output = append(result, output, space, u"\n", 1);
            if (output == SIZE_MAX) break;
            count = 0;
            from += line + 1;
            left -= line + 1;
        }
        at = end;
    }
    if (output != SIZE_MAX) output = append_line(words, pieces, count, result, output, space);
    written = output == SIZE_MAX ? 0 : output;
done:
    free(steps);
    free(pieces);
    return written;
}

const uint16_t *sr_words_original(const struct sr_words *words, const uint16_t *text, size_t length, size_t *found) {
    for (uint32_t i = 0; i < words->count; ++i) {
        const struct entry *entry = &words->entries[i];
        if (entry->translated != length || memcmp(entry->translation, text, length * sizeof(*text)) != 0) continue;
        *found = entry->length;
        return entry->text;
    }
    return NULL;
}
