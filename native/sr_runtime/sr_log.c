/* SR-C3 logging: stderr on both flavors, logcat on Android. */

#include "sr_runtime_internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

#define SR_LOG_TAG "armport-sr"

#if !defined(__ANDROID__) || defined(SR_ENABLE_LIVE_LOG)
static atomic_int sr_log_level = SR_LOG_INFO;
#else
static atomic_int sr_log_level = SR_LOG_WARN;
#endif

void sr_log_set_level(int level) {
    if (level < SR_LOG_ERROR) level = SR_LOG_ERROR;
    if (level > SR_LOG_DEBUG) level = SR_LOG_DEBUG;
    atomic_store(&sr_log_level, level);
}

static void sr_write_all(int descriptor, const char *text, size_t length) {
    while (length != 0) {
        const ssize_t written = write(descriptor, text, length);
        if (written <= 0) return;
        text += written;
        length -= (size_t)written;
    }
}

void sr_log(int level, const char *format, ...) {
    if (level > atomic_load(&sr_log_level)) return;
    static const char *const labels[] = {"E", "W", "I", "D"};
    char message[1024];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);
    char line[1100];
    const int length = snprintf(line, sizeof(line), "%s/%s: %s\n",
                                labels[level < 0 ? 0 : level > 3 ? 3 : level], SR_LOG_TAG,
                                message);
    if (length > 0) {
        sr_write_all(STDERR_FILENO, line,
                     (size_t)length < sizeof(line) ? (size_t)length : sizeof(line) - 1);
    }
#if defined(__ANDROID__)
    static const int priorities[] = {
        ANDROID_LOG_ERROR, ANDROID_LOG_WARN, ANDROID_LOG_INFO, ANDROID_LOG_DEBUG,
    };
    __android_log_write(priorities[level < 0 ? 0 : level > 3 ? 3 : level], SR_LOG_TAG, message);
#endif
}

void sr_text_reset(struct sr_text *text) {
    text->length = 0;
    text->buffer[0] = '\0';
}

void sr_text_string(struct sr_text *text, const char *value) {
    while (value != NULL && *value != '\0' && text->length + 1 < sizeof(text->buffer)) {
        text->buffer[text->length++] = *value++;
    }
    text->buffer[text->length] = '\0';
}

void sr_text_hex(struct sr_text *text, uint64_t value, int digits) {
    static const char kDigits[] = "0123456789abcdef";
    char scratch[16];
    if (digits < 1) digits = 1;
    if (digits > 16) digits = 16;
    for (int index = digits - 1; index >= 0; --index) {
        scratch[index] = kDigits[value & 0xf];
        value >>= 4;
    }
    for (int index = 0; index < digits && text->length + 1 < sizeof(text->buffer); ++index) {
        text->buffer[text->length++] = scratch[index];
    }
    text->buffer[text->length] = '\0';
}

void sr_text_decimal(struct sr_text *text, uint64_t value) {
    char scratch[20];
    int count = 0;
    do {
        scratch[count++] = (char)('0' + value % 10);
        value /= 10;
    } while (value != 0 && count < 20);
    while (count > 0 && text->length + 1 < sizeof(text->buffer)) {
        text->buffer[text->length++] = scratch[--count];
    }
    text->buffer[text->length] = '\0';
}

void sr_emit_line(const struct sr_text *text, int fatal) {
    sr_write_all(STDERR_FILENO, text->buffer, text->length);
    sr_write_all(STDERR_FILENO, "\n", 1);
#if defined(__ANDROID__)
    __android_log_write(fatal ? ANDROID_LOG_FATAL : ANDROID_LOG_ERROR, SR_LOG_TAG, text->buffer);
#else
    (void)fatal;
#endif
}
