#ifndef ARMPORT_SR_UNITY_WORDS_H
#define ARMPORT_SR_UNITY_WORDS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The texts of one language, made by unity_text.py. */
struct sr_words;
struct sr_words *sr_words_open(const char *path);

/* Translates a text as the game draws it, which may be joined from several of
 * its own texts, numbers and names. Returns the length written to `result`, or 0
 * if the text is not one of the game's or does not fit. */
size_t sr_words_translate(const struct sr_words *words, const uint16_t *text, size_t length,
                          uint16_t *result, size_t space);
/* The game's text that `text` is the translation of, or NULL. */
const uint16_t *sr_words_original(const struct sr_words *words, const uint16_t *text, size_t length,
                                  size_t *found);
#endif
