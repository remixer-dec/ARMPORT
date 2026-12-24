/* Another language for the texts a Unity game draws. The game keeps its own
 * texts, because it may also compare them, look things up by them or save them.
 * The engine functions that draw or measure a text get the translated one
 * instead. ARMPORT_LANGUAGE_TEXTS names the file with the translations.
 */
#include "sr_hle_internal.h"
#include "sr_unity_words.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

/* MonoString and UnityEngine.GUIContent, whose first field is the text. */
#define STRING_LENGTH 8U
#define STRING_TEXT 12U
#define CONTENT_TEXT 8U
#define LONGEST 2048U
#define KNOWN 1024U
#define ARGUMENTS 32U

static const struct sr_words *words;
/* The last text with each hash. string is 0 for one that stays as it is. */
static struct known { uint32_t string, handle, length, translated; uint16_t *text; } known[KNOWN];

static uint32_t engine_call(struct sr_hle_frame *frame, uint32_t function, uint32_t a, uint32_t b) {
    struct sr_guest_call call = {.target = function, .arguments = {a, b}};
    if (sr_rt_call_guest(&call) != SR_CALL_OK) sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED);
    return call.result[0];
}

/* The letters of a Mono string, or NULL if there is nothing to translate. */
static const uint16_t *letters_of(struct sr_hle_frame *frame, uint32_t string, uint32_t *length) {
    const uint8_t *object = string == 0 ? NULL : sr_hle_guest(frame, string, STRING_TEXT, false);
    if (object == NULL) return NULL;
    memcpy(length, object + STRING_LENGTH, sizeof(*length));
    if (*length == 0 || *length > LONGEST) return NULL;
    return sr_hle_guest(frame, string + STRING_TEXT, *length * 2U, false);
}

static uint32_t new_string(struct sr_hle_frame *frame, const uint16_t *text, size_t length) {
    const uint32_t domain = engine_call(frame, sr_hle_game_text.get_domain, 0, 0);
    const uint32_t string = frame->status != 0 ? 0 : engine_call(frame, sr_hle_game_text.new_string, domain, (uint32_t)length);
    void *letters = string == 0 ? NULL : sr_hle_guest(frame, string + STRING_TEXT, (uint32_t)length * 2U, true);
    if (letters == NULL) return 0;
    memcpy(letters, text, length * 2U);
    return string;
}

/* The string to draw instead, or the same one. */
static uint32_t translated(struct sr_hle_frame *frame, uint32_t string) {
    uint32_t length, hash = 0;
    const uint16_t *text = letters_of(frame, string, &length);
    if (text == NULL) return string;
    for (uint32_t i = 0; i < length; ++i) hash = hash * 31U + text[i];
    struct known *entry = &known[(hash ^ hash >> 10 ^ hash >> 20) % KNOWN];
    if (entry->text != NULL && entry->length == length && memcmp(entry->text, text, length * 2U) == 0)
        return entry->string != 0 ? entry->string : string;
    uint16_t result[LONGEST];
    const size_t size = sr_words_translate(words, text, length, result, LONGEST);
    uint16_t *copy = malloc(length * 2U);
    if (copy == NULL) return string;
    memcpy(copy, text, length * 2U);
    /* The collector does not see this table, so a handle keeps the string. */
    const uint32_t made = size == 0 ? 0 : new_string(frame, result, size);
    const uint32_t handle = made == 0 ? 0 : engine_call(frame, sr_hle_game_text.keep, made, 0);
    if (entry->handle != 0) (void)engine_call(frame, sr_hle_game_text.release, entry->handle, 0);
    free(entry->text);
    *entry = (struct known){made, handle, length, (uint32_t)size, copy};
    return made != 0 ? made : string;
}

/* What the game set, for one that reads its text back. */
static uint32_t original(struct sr_hle_frame *frame, uint32_t string) {
    uint32_t length;
    const uint16_t *text = letters_of(frame, string, &length);
    if (text == NULL) return string;
    for (const struct known *entry = known; entry < known + KNOWN; ++entry) {
        if (entry->string == 0 || entry->translated != length) continue;
        const void *shown = sr_hle_guest(frame, entry->string + STRING_TEXT, length * 2U, false);
        if (shown == NULL || memcmp(shown, text, length * 2U) != 0) continue;
        const uint32_t made = new_string(frame, entry->text, entry->length);
        return made != 0 ? made : string;
    }
    size_t size;
    const uint16_t *own = sr_words_original(words, text, length, &size);
    const uint32_t made = own == NULL ? 0 : new_string(frame, own, size);
    return made != 0 ? made : string;
}

/* Unity only calls these from its main thread. */
void sr_rt_hle_unity_text(struct sr_hle_frame *frame, uint32_t number) {
    const struct sr_hle_text_function *function = &sr_hle_game_text.functions[number];
    uint32_t arguments[ARGUMENTS] = {frame->core[0], frame->core[1], frame->core[2], frame->core[3]};
    const uint32_t rest = function->words > 4U ? function->words - 4U : 0;
    if (rest != 0) {
        const void *stack = sr_hle_guest(frame, frame->guest_sp, rest * 4U, false);
        if (stack == NULL) return;
        memcpy(arguments + 4, stack, rest * 4U);
    }
    uint8_t *field = NULL;
    uint32_t before = 0;
    if (function->kind == SR_HLE_TEXT_STRING) {
        arguments[function->argument] = translated(frame, arguments[function->argument]);
    } else if (function->kind == SR_HLE_TEXT_CONTENT && arguments[function->argument] != 0) {
        field = sr_hle_guest(frame, arguments[function->argument] + CONTENT_TEXT, 4, true);
        if (field == NULL) return;
        memcpy(&before, field, sizeof(before));
        const uint32_t after = translated(frame, before);
        if (after != before) memcpy(field, &after, sizeof(after));
        else field = NULL;
    }
    if (frame->status != 0) return;
    struct sr_guest_call call = {.target = function->original, .arguments = {
        arguments[0], arguments[1], arguments[2], arguments[3]},
        .stack_argument_count = rest, .stack_arguments = arguments + 4};
    const int status = sr_rt_call_guest(&call);
    if (field != NULL) memcpy(field, &before, sizeof(before));
    if (status != SR_CALL_OK) { sr_hle_fail(frame, SR_TRAP_IMPORT_UNIMPLEMENTED); return; }
    frame->result[0] = function->kind == SR_HLE_TEXT_RESULT ? original(frame, call.result[0]) : call.result[0];
    frame->result[1] = call.result[1];
}

int sr_rt_hle_game_text(const struct sr_runtime_tables *tables) {
    const char *path = getenv("ARMPORT_LANGUAGE_TEXTS");
    if (&sr_hle_game_text == NULL || path == NULL || path[0] == '\0') return 0;
    if (words == NULL) words = sr_words_open(path);
    if (words == NULL) return ENOENT;
    int status = 0;
    for (uint32_t i = 0; i < sr_hle_game_text.count && status == 0; ++i) {
        const struct sr_hle_text_function *function = &sr_hle_game_text.functions[i];
        status = sr_rt_replace_engine_function(tables, function->slot, function->original,
                                               sr_rt_register_hostcall(function->bridge));
    }
    return status;
}
