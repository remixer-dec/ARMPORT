/* Pure 32-bit functions: digests, character classes, addresses and searches. */
#include "libc32.h"
#include <arpa/inet.h>
#include <inttypes.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include <zlib.h>
#undef bsearch /* A macro in some C libraries. */

/* The layout every caller of Android's SHA1 functions allocates itself. */
struct sha1_context {
    uint32_t state[5], count[2];
    uint8_t buffer[64];
};

static uint32_t rotate(uint32_t value, unsigned bits) { return value << bits | value >> (32 - bits); }

static void sha1_block(uint32_t state[5], const uint8_t *block) {
    uint32_t w[80], a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (unsigned i = 0; i < 16; ++i)
        w[i] = (uint32_t)block[4 * i] << 24 | (uint32_t)block[4 * i + 1] << 16 |
               (uint32_t)block[4 * i + 2] << 8 | block[4 * i + 3];
    for (unsigned i = 16; i < 80; ++i) w[i] = rotate(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (unsigned i = 0; i < 80; ++i) {
        uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d :
                     i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
        uint32_t k = i < 20 ? 0x5a827999U : i < 40 ? 0x6ed9eba1U : i < 60 ? 0x8f1bbcdcU : 0xca62c1d6U;
        uint32_t next = rotate(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rotate(b, 30); b = a; a = next;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
}

void SHA1Init(struct sha1_context *context) {
    static const uint32_t start[5] = {0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U};
    memcpy(context->state, start, sizeof(start));
    context->count[0] = context->count[1] = 0;
}

/* count[0] holds the low word of the length in bits, as in Android. */
void SHA1Update(struct sha1_context *context, const uint8_t *data, unsigned size) {
    unsigned used = context->count[0] >> 3 & 63;
    uint32_t low = context->count[0] + (size << 3);
    context->count[1] += (size >> 29) + (low < context->count[0]);
    context->count[0] = low;
    while (size != 0) {
        unsigned part = 64 - used < size ? 64 - used : size;
        memcpy(context->buffer + used, data, part);
        data += part; size -= part; used += part;
        if (used == 64) { sha1_block(context->state, context->buffer); used = 0; }
    }
}

void SHA1Final(uint8_t digest[20], struct sha1_context *context) {
    uint8_t length[8];
    for (unsigned i = 0; i < 8; ++i) length[i] = (uint8_t)(context->count[i < 4] >> (24 - 8 * (i & 3)));
    SHA1Update(context, (const uint8_t *)"\200", 1);
    while ((context->count[0] >> 3 & 63) != 56) SHA1Update(context, (const uint8_t *)"", 1);
    SHA1Update(context, length, 8);
    for (unsigned i = 0; i < 20; ++i) digest[i] = (uint8_t)(context->state[i >> 2] >> (24 - 8 * (i & 3)));
}

/* Android's own class values, which differ from other C libraries. */
int __fpclassifyf(float value) {
    uint32_t bits;
    memcpy(&bits, &value, sizeof(bits));
    uint32_t exponent = bits >> 23 & 255, fraction = bits & 0x7fffff;
    if (exponent == 255) return fraction ? 2 : 1;
    if (exponent != 0) return 4;
    return fraction ? 8 : 16;
}

long atol(const char *text) { return strtol(text, NULL, 10); }
long long atoll(const char *text) { return strtoll(text, NULL, 10); }
unsigned long long strtoull(const char *text, char **end, int base) { return strtoumax(text, end, base); }
div_t div(int a, int b) { return (div_t){a / b, a % b}; }
ldiv_t ldiv(long a, long b) { return (ldiv_t){a / b, a % b}; }

char *strndup(const char *text, size_t limit) {
    size_t size = 0;
    while (size < limit && text[size] != '\0') ++size;
    char *copy = malloc(size + 1);
    if (copy == NULL) return NULL;
    memcpy(copy, text, size);
    copy[size] = '\0';
    return copy;
}

void *bsearch(const void *key, const void *base, size_t count, size_t width,
              int (*compare)(const void *, const void *)) {
    const char *low = base;
    while (count != 0) {
        const char *middle = low + (count >> 1) * width;
        int order = compare(key, middle);
        if (order == 0) return (void *)middle;
        if (order > 0) { low = middle + width; --count; }
        count >>= 1;
    }
    return NULL;
}

int iswcntrl(wint_t c) { return c < 32 || c == 127; }
int iswlower(wint_t c) { return c >= 'a' && c <= 'z'; }
int iswprint(wint_t c) { return c >= 32 && c < 127; }
int iswgraph(wint_t c) { return c > 32 && c < 127; }
int iswpunct(wint_t c) {
    return iswgraph(c) && !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !iswlower(c);
}

static int parse_ipv4(const char *text, uint8_t *out) {
    for (unsigned part = 0; part < 4; ++part) {
        unsigned value = 0, digits = 0;
        for (; *text >= '0' && *text <= '9'; ++text, ++digits) {
            if (digits != 0 && value == 0) return 0; /* No leading zeros. */
            value = value * 10 + (unsigned)(*text - '0');
            if (value > 255) return 0;
        }
        if (digits == 0 || *text != (part == 3 ? '\0' : '.')) return 0;
        ++text;
        out[part] = (uint8_t)value;
    }
    return 1;
}

static int parse_ipv6(const char *text, uint8_t *out) {
    uint8_t bytes[16] = {0};
    int used = 0, gap = -1;
    if (text[0] == ':' && *++text != ':') return 0;
    while (*text != '\0') {
        if (*text == ':') {
            if (gap >= 0) return 0;
            gap = used;
            if (*++text == '\0') break;
            continue;
        }
        const char *start = text;
        unsigned value = 0, digits = 0;
        for (;; ++text, ++digits) {
            char c = *text;
            unsigned digit = c >= '0' && c <= '9' ? (unsigned)(c - '0') :
                             c >= 'a' && c <= 'f' ? (unsigned)(c - 'a') + 10 :
                             c >= 'A' && c <= 'F' ? (unsigned)(c - 'A') + 10 : 16;
            if (digit == 16) break;
            if (digits == 4) return 0;
            value = value << 4 | digit;
        }
        if (*text == '.') {
            if (used > 12 || !parse_ipv4(start, bytes + used)) return 0;
            used += 4;
            break;
        }
        if (digits == 0 || used == 16) return 0;
        bytes[used++] = (uint8_t)(value >> 8);
        bytes[used++] = (uint8_t)value;
        if (*text == ':') { if (*++text == '\0') return 0; }
        else if (*text != '\0') return 0;
    }
    if (gap < 0 ? used != 16 : used == 16) return 0;
    if (gap >= 0) {
        int tail = used - gap;
        memmove(bytes + 16 - tail, bytes + gap, (size_t)tail);
        memset(bytes + gap, 0, (size_t)(16 - used));
    }
    memcpy(out, bytes, 16);
    return 1;
}

int inet_pton(int family, const char *text, void *out) {
    uint8_t address[16];
    int valid;
    if (family == AF_INET) valid = parse_ipv4(text, address);
    else if (family == AF_INET6) valid = parse_ipv6(text, address);
    else { errno = EAFNOSUPPORT; return -1; }
    if (valid) memcpy(out, address, family == AF_INET ? 4 : 16);
    return valid;
}

const char *inet_ntop(int family, const void *address, char *out, socklen_t capacity) {
    const uint8_t *bytes = address;
    char text[64];
    int used = 0;
    if (family == AF_INET) {
        used = snprintf(text, sizeof(text), "%u.%u.%u.%u", bytes[0], bytes[1], bytes[2], bytes[3]);
    } else if (family == AF_INET6) {
        unsigned words[8];
        int best = -1, longest = 1; /* A single zero group is written out. */
        for (int i = 0; i < 8; ++i) words[i] = (unsigned)bytes[2 * i] << 8 | bytes[2 * i + 1];
        for (int i = 0; i < 8; ++i) {
            int run = 0;
            while (i + run < 8 && words[i + run] == 0) ++run;
            if (run > longest) { best = i; longest = run; }
            if (run > 0) i += run - 1;
        }
        int mapped = best == 0 && (longest == 6 || (longest == 5 && words[5] == 0xffff));
        for (int i = 0; i < 8; ++i) {
            if (i == best) {
                used += snprintf(text + used, sizeof(text) - (size_t)used, "::");
                i += longest - 1;
            } else if (mapped && i == 6) {
                used += snprintf(text + used, sizeof(text) - (size_t)used, "%s%u.%u.%u.%u",
                                 text[used - 1] == ':' ? "" : ":", bytes[12], bytes[13], bytes[14], bytes[15]);
                break;
            } else {
                used += snprintf(text + used, sizeof(text) - (size_t)used, "%s%x",
                                 used == 0 || text[used - 1] == ':' ? "" : ":", words[i]);
            }
        }
    } else {
        errno = EAFNOSUPPORT;
        return NULL;
    }
    if ((socklen_t)used >= capacity) { errno = ENOSPC; return NULL; }
    memcpy(out, text, (size_t)used + 1);
    return out;
}

const char *gai_strerror(int code) {
    static const char *const messages[] = {
        "Success", "Address family for hostname not supported", "Temporary failure in name resolution",
        "Invalid value for ai_flags", "Non-recoverable failure in name resolution", "ai_family not supported",
        "Memory allocation failure", "No address associated with hostname",
        "hostname nor servname provided, or not known", "servname not supported for ai_socktype",
        "ai_socktype not supported", "System error returned in errno", "Invalid value for hints",
        "Resolved protocol is unknown", "Argument buffer overflow",
    };
    return code >= 0 && code < (int)(sizeof(messages) / sizeof(messages[0])) ? messages[code] : "Unknown error";
}

/* A failed gethostbyname() reports "host not found"; nothing records more. */
int *__get_h_errno(void) {
    static int value;
    value = HOST_NOT_FOUND;
    return &value;
}

int inflateInit_(z_streamp stream, const char *version, int size) {
    return inflateInit2_(stream, 15, version, size);
}

int deflateInit_(z_streamp stream, int level, const char *version, int size) {
    return deflateInit2_(stream, level, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY, version, size);
}
