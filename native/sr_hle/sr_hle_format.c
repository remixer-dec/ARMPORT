#include "sr_hle_internal.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <android/log.h>
#endif

/* D4 owns FILE conversion when linked into the native product. The standalone
 * historical formatter retains its existing linkage and contract. */
extern int sr_rt_marshal_file_output(struct sr_hle_frame *, const char *, size_t)
    __attribute__((weak));
extern int sr_rt_marshal_render_printf(struct sr_hle_frame *, uint32_t, unsigned,
                                       uint32_t, char **, size_t *) __attribute__((weak));
extern void sr_rt_marshal_scan_string(struct sr_hle_frame *) __attribute__((weak));

enum {
    SR_FORMAT_PRINTF,
    SR_FORMAT_FPRINTF,
    SR_FORMAT_SPRINTF,
    SR_FORMAT_SNPRINTF,
    SR_FORMAT_VSPRINTF,
    SR_FORMAT_VSNPRINTF,
    SR_FORMAT_ANDROID_LOG,
};

struct output {
    char *bytes;
    size_t length;
    size_t capacity;
};

static int output_reserve(struct output *out, size_t extra) {
    if (extra > SR_HLE_STRING_LIMIT || out->length > SR_HLE_STRING_LIMIT - extra) return EOVERFLOW;
    size_t required = out->length + extra + 1;
    if (required <= out->capacity) return 0;
    size_t capacity = out->capacity != 0 ? out->capacity : 128;
    while (capacity < required) {
        if (capacity >= SR_HLE_STRING_LIMIT / 2) { capacity = SR_HLE_STRING_LIMIT + 1; break; }
        capacity *= 2;
    }
    char *grown = realloc(out->bytes, capacity);
    if (grown == NULL) return ENOMEM;
    out->bytes = grown; out->capacity = capacity;
    return 0;
}

static int output_bytes(struct output *out, const char *bytes, size_t size) {
    int status = output_reserve(out, size);
    if (status != 0) return status;
    memcpy(out->bytes + out->length, bytes, size);
    out->length += size; out->bytes[out->length] = '\0';
    return 0;
}

static int output_host_format(struct output *out, const char *format, ...) {
    char local[256];
    va_list arguments;
    va_start(arguments, format);
    int count = vsnprintf(local, sizeof(local), format, arguments);
    va_end(arguments);
    if (count < 0) return EINVAL;
    if ((size_t)count < sizeof(local)) return output_bytes(out, local, (size_t)count);
    char *large = malloc((size_t)count + 1);
    if (large == NULL) return ENOMEM;
    va_start(arguments, format);
    int repeated = vsnprintf(large, (size_t)count + 1, format, arguments);
    va_end(arguments);
    int status = repeated == count ? output_bytes(out, large, (size_t)count) : EINVAL;
    free(large);
    return status;
}

static bool flag_character(char value) {
    return value == '-' || value == '+' || value == ' ' || value == '#' || value == '0' ||
           value == '\'';
}

static int token_number(char *token, size_t *used, int value) {
    char bytes[24];
    int count = snprintf(bytes, sizeof(bytes), "%d", value);
    if (count < 0 || *used + (size_t)count >= 60) return EOVERFLOW;
    memcpy(token + *used, bytes, (size_t)count); *used += (size_t)count;
    return 0;
}

static int render_conversion(struct sr_hle_frame *frame, struct sr_hle_cursor *cursor,
                             struct output *out, const char **format_pointer) {
    const char *at = *format_pointer;
    char token[64] = {'%'};
    size_t used = 1;
    while (flag_character(*at)) {
        if (used + 1 >= sizeof(token)) return EOVERFLOW;
        token[used++] = *at++;
    }
    if (*at == '*') {
        int width = (int32_t)sr_hle_cursor_u32(cursor); ++at;
        if (width < 0) {
            if (memchr(token, '-', used) == NULL) token[used++] = '-';
            if (width == INT_MIN) return EOVERFLOW;
            width = -width;
        }
        if (token_number(token, &used, width) != 0) return EOVERFLOW;
    } else {
        while (isdigit((unsigned char)*at)) {
            if (used + 5 >= sizeof(token)) return EOVERFLOW;
            token[used++] = *at++;
        }
    }
    int precision = -1;
    if (*at == '.') {
        if (used + 5 >= sizeof(token)) return EOVERFLOW;
        token[used++] = *at++;
        if (*at == '*') {
            precision = (int32_t)sr_hle_cursor_u32(cursor); ++at;
            if (precision >= 0 && token_number(token, &used, precision) != 0) return EOVERFLOW;
            if (precision < 0) --used; /* A negative star means omitted precision. */
        } else {
            precision = 0;
            while (isdigit((unsigned char)*at)) {
                if (used + 5 >= sizeof(token)) return EOVERFLOW;
                if (precision > (INT_MAX - (*at - '0')) / 10) return EOVERFLOW;
                precision = precision * 10 + (*at - '0');
                token[used++] = *at++;
            }
        }
    }
    enum { LEN_DEFAULT, LEN_HH, LEN_H, LEN_L, LEN_LL } length = LEN_DEFAULT;
    if (at[0] == 'h' && at[1] == 'h') { length = LEN_HH; at += 2; }
    else if (*at == 'h') { length = LEN_H; ++at; }
    else if (at[0] == 'l' && at[1] == 'l') { length = LEN_LL; at += 2; }
    else if (*at == 'l') { length = LEN_L; ++at; }
    else if (*at == 'j') { length = LEN_LL; ++at; }
    else if (*at == 'z' || *at == 't') { length = LEN_L; ++at; }
    else if (*at == 'q') { length = LEN_LL; ++at; }
    else if (*at == 'L') ++at; /* long double is double on ARM32 */
    char conversion = *at;
    /* Bionic: "%" at the end prints nothing, an unknown conversion prints itself as %c.
     * Game text used as a format (skill descriptions with "5%") relies on this. */
    if (conversion == '\0') { *format_pointer = at; return 0; }
    if (strchr("CSm", conversion) != NULL) return ENOTSUP;
    if (strchr("diuoxXcspnfFeEgGaA%", conversion) == NULL) {
        token[used++] = 'c'; token[used] = '\0';
        *format_pointer = at + 1;
        return output_host_format(out, token, (int)(unsigned char)conversion);
    }
    ++at;
    if (conversion == 'n') return EPERM;
    if (strchr("csp", conversion) && length != LEN_DEFAULT) return ENOTSUP;
    if (conversion == '%') {
        *format_pointer = at;
        return output_bytes(out, "%", 1);
    }
    bool wide = length == LEN_LL;
    if (wide && strchr("diuoxX", conversion) != NULL) {
        token[used++] = 'l'; token[used++] = 'l';
    }
    token[used++] = conversion; token[used] = '\0';
    int status = 0;
    if (strchr("di", conversion) != NULL) {
        int64_t value = wide ? (int64_t)sr_hle_cursor_u64(cursor) :
                               (int32_t)sr_hle_cursor_u32(cursor);
        if (length == LEN_H) value = (int16_t)value;
        if (length == LEN_HH) value = (int8_t)value;
        status = wide ? output_host_format(out, token, (long long)value) :
                        output_host_format(out, token, (int)value);
    } else if (strchr("uoxX", conversion) != NULL) {
        uint64_t value = wide ? sr_hle_cursor_u64(cursor) : sr_hle_cursor_u32(cursor);
        if (length == LEN_H) value = (uint16_t)value;
        if (length == LEN_HH) value = (uint8_t)value;
        status = wide ? output_host_format(out, token, (unsigned long long)value) :
                        output_host_format(out, token, (unsigned)value);
    } else if (conversion == 'c') {
        status = output_host_format(out, token, (int)sr_hle_cursor_u32(cursor));
    } else if (conversion == 's') {
        uint32_t guest = sr_hle_cursor_u32(cursor);
        const char *string = guest ? sr_hle_string_precision(frame, guest, precision) : "(null)";
        if (string == NULL) return EFAULT;
        status = output_host_format(out, token, string);
    } else if (conversion == 'p') {
        uint32_t guest = sr_hle_cursor_u32(cursor);
        status = output_host_format(out, token, (void *)(uintptr_t)guest);
    } else {
        uint64_t bits = sr_hle_cursor_u64(cursor);
        double value;
        memcpy(&value, &bits, sizeof(value));
        status = output_host_format(out, token, value);
    }
    *format_pointer = at;
    return status;
}

static int format_words(struct sr_hle_frame *frame, const char *format,
                        struct sr_hle_cursor *cursor, struct output *out) {
    while (*format != '\0') {
        const char *percent = strchr(format, '%');
        if (percent == NULL) return output_bytes(out, format, strlen(format));
        int status = output_bytes(out, format, (size_t)(percent - format));
        if (status != 0) return status;
        format = percent + 1;
        status = render_conversion(frame, cursor, out, &format);
        if (status != 0) return status;
        if (frame->status != SR_HLE_OK) return EFAULT;
    }
    return 0;
}

void sr_hle_format_call(struct sr_hle_frame *frame, unsigned kind) {
    int incoming_errno=errno;
    uint32_t destination = 0, format_guest = 0, capacity = 0;
    const char *tag=NULL;
    struct sr_hle_cursor cursor = {.frame = frame};
    switch (kind) {
    case SR_FORMAT_PRINTF: format_guest = frame->core[0]; cursor.word = 1; break;
    case SR_FORMAT_FPRINTF: format_guest = frame->core[1]; cursor.word = 2; break;
    case SR_FORMAT_SPRINTF:
        destination = frame->core[0]; format_guest = frame->core[1];
        capacity = SR_HLE_STRING_LIMIT; cursor.word = 2; break;
    case SR_FORMAT_SNPRINTF:
        destination = frame->core[0]; capacity = frame->core[1];
        format_guest = frame->core[2]; cursor.word = 3; break;
    case SR_FORMAT_VSPRINTF:
        destination = frame->core[0]; format_guest = frame->core[1];
        capacity = SR_HLE_STRING_LIMIT; cursor.va_guest = frame->core[2]; break;
    case SR_FORMAT_VSNPRINTF:
        destination = frame->core[0]; capacity = frame->core[1];
        format_guest = frame->core[2]; cursor.va_guest = frame->core[3]; break;
    case SR_FORMAT_ANDROID_LOG:
        tag=frame->core[1]?sr_hle_string(frame,frame->core[1]):NULL;
        if (frame->status) return;
        format_guest = frame->core[2]; cursor.word = 3; break;
    default: sr_hle_fail(frame, SR_HLE_FORMAT_UNSUPPORTED); return;
    }
    char *format = sr_hle_string(frame, format_guest);
    if (format == NULL) return;
    struct output out = {0};
    int status = ENOTSUP;
    if (sr_rt_marshal_render_printf != NULL && strchr(format, '%') != NULL) {
        unsigned first_word = kind == SR_FORMAT_VSPRINTF || kind == SR_FORMAT_VSNPRINTF ?
            UINT_MAX : cursor.word;
        status = sr_rt_marshal_render_printf(frame, format_guest, first_word, cursor.va_guest,
                                             &out.bytes, &out.length);
    }
    /* Retain the standalone renderer and Bionic's legacy handling of unknown
       conversions and a trailing percent until the shared parser covers them. */
    if (status == ENOTSUP || status == EINVAL)
        status = format_words(frame, format, &cursor, &out);
    if (status != 0) {
        free(out.bytes);
        sr_hle_fail(frame, status == EPERM || status == ENOTSUP ?
                           SR_TRAP_IMPORT_UNIMPLEMENTED : SR_TRAP_WINDOW_RANGE);
        return;
    }
    uint32_t result=out.length>INT_MAX?INT_MAX:(uint32_t)out.length;
    if (destination != 0 && capacity != 0) {
        uint32_t copied = out.length < capacity - 1 ? (uint32_t)out.length : capacity - 1;
        char *target = sr_hle_guest(frame, destination, copied + 1, true);
        if (target != NULL) { memcpy(target, out.bytes != NULL ? out.bytes : "", copied); target[copied] = 0; }
    }
#ifdef __ANDROID__
    else if (kind==SR_FORMAT_ANDROID_LOG) {
        /* Keep liblog's real filtering, clipping, return and errno contract.
           The shared renderer supplies guest-ABI values, not a stderr facade. */
        errno=incoming_errno;
        result=(uint32_t)__android_log_print((int)frame->core[0],tag,"%s",out.bytes?out.bytes:"");
    }
#else
    (void)tag;(void)incoming_errno;
#endif
    bool print_stream=kind==SR_FORMAT_PRINTF || kind==SR_FORMAT_FPRINTF;
#ifndef __ANDROID__
    print_stream=print_stream || kind==SR_FORMAT_ANDROID_LOG;
#endif
    if (print_stream) {
        if (kind == SR_FORMAT_FPRINTF && sr_rt_marshal_file_output != NULL) {
            result = (uint32_t)sr_rt_marshal_file_output(frame, out.bytes ? out.bytes : "", out.length);
        } else {
            int descriptor = kind == SR_FORMAT_FPRINTF && frame->core[0] == 2 ? STDERR_FILENO :
                             kind == SR_FORMAT_ANDROID_LOG ? STDERR_FILENO : STDOUT_FILENO;
            if (out.length != 0) {
                ssize_t written = write(descriptor, out.bytes, out.length);
                (void)written;
            }
        }
    }
    sr_hle_finish(frame, result);
    sr_hle_sync_errno(frame, errno);
    free(out.bytes);
}

void sr_hle_printf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_PRINTF); }
void sr_hle_fprintf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_FPRINTF); }
void sr_hle_sprintf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_SPRINTF); }
void sr_hle_snprintf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_SNPRINTF); }
void sr_hle_vsprintf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_VSPRINTF); }
void sr_hle_vsnprintf(struct sr_hle_frame *frame) { sr_hle_format_call(frame, SR_FORMAT_VSNPRINTF); }
void sr_hle___android_log_print(struct sr_hle_frame *frame) {
    sr_hle_format_call(frame, SR_FORMAT_ANDROID_LOG);
}

void sr_hle_scan_call(struct sr_hle_frame *frame) {
    const char *input=sr_hle_string(frame,frame->core[0]);
    const char *format=sr_hle_string(frame,frame->core[1]);
    if (!input || !format) return;
    /* Every scanf vararg is a POINTER. One host call preserves matching,
       suppression, locale, partial writes and errno for the whole format.
       Only LP64 integer modifiers are normalized to the guest's ILP32 ABI. */
    enum { MAX_OUTPUTS=24, D, HH, H, L, LL };
    union scan_value { signed char i8;unsigned char u8;short i16;unsigned short u16;
        int i32;unsigned u32;long long i64;unsigned long long u64;
        float f32;double f64;void *pointer; };
    struct scan_output { union scan_value value;char *string;uint32_t guest,limit;
        unsigned bytes;char conversion; } outputs[MAX_OUTPUTS]={0};
    void *pointers[MAX_OUTPUTS]={0};
    unsigned count=0;struct output normalized={0};
    struct sr_hle_cursor cursor={.frame=frame,.word=2};
    size_t input_length=strlen(input);
    int status=0;
    while (*format) {
        if (*format!='%') {
            status=output_bytes(&normalized,format++,1);if (status) goto rejected;continue;
        }
        ++format;
        if (*format=='%') {
            status=output_bytes(&normalized,"%%",2);++format;if (status) goto rejected;continue;
        }
        bool suppressed=*format=='*';if (suppressed) ++format;
        unsigned width=0;bool explicit_width=isdigit((unsigned char)*format);
        while (isdigit((unsigned char)*format)) {
            unsigned digit=(unsigned)(*format++-'0');
            if (width>(SR_HLE_STRING_LIMIT-digit)/10) goto rejected;
            width=width*10+digit;
        }
        if (explicit_width && !width) goto rejected;
        unsigned length=D;
        if (format[0]=='h' && format[1]=='h') { length=HH;format+=2; }
        else if (*format=='h') { length=H;++format; }
        else if (format[0]=='l' && format[1]=='l') { length=LL;format+=2; }
        else if (*format=='l') { length=L;++format; }
        else if (*format=='j') { length=LL;++format; }
        else if (*format=='z' || *format=='t') { length=L;++format; }
        char conversion=*format;
        if (!conversion || !strchr("diuoxXpcsfFeEgGaA[",conversion) ||
            (strchr("csp[",conversion) && length!=D) ||
            (strchr("fFeEgGaA",conversion) && length!=D && length!=L)) goto rejected;
        const char *conversion_start=format++;
        if (conversion=='[') {
            if (*format=='^') ++format;
            if (*format==']') ++format;
            while (*format && *format!=']') ++format;
            if (!*format) goto rejected;
            ++format;
        }
        char prefix[32];int used=snprintf(prefix,sizeof(prefix),"%%%s",suppressed?"*":"");
        if (width) used+=snprintf(prefix+used,sizeof(prefix)-(size_t)used,"%u",width);
        const char *modifier=length==HH?"hh":length==H?"h":length==LL?"ll":
            length==L && strchr("fFeEgGaA",conversion)?"l":"";
        used+=snprintf(prefix+used,sizeof(prefix)-(size_t)used,"%s",modifier);
        status=output_bytes(&normalized,prefix,(size_t)used);
        if (!status) status=output_bytes(&normalized,conversion_start,(size_t)(format-conversion_start));
        if (status) goto rejected;
        if (suppressed) continue;
        if (count==MAX_OUTPUTS) goto rejected;
        struct scan_output *o=&outputs[count];
        o->guest=sr_hle_cursor_u32(&cursor);o->conversion=conversion;
        if (frame->status) goto rejected;
        if (strchr("cs[",conversion)) {
            o->limit=width?width:conversion=='c'?1:(uint32_t)input_length;
            o->string=calloc((size_t)o->limit+1,1);pointers[count]=o->string;
            if (!o->string) goto rejected;
        } else if (strchr("fFeEgGaA",conversion)) {
            o->bytes=length==L?8:4;pointers[count]=length==L?(void *)&o->value.f64:(void *)&o->value.f32;
        } else if (conversion=='p') { o->bytes=4;pointers[count]=&o->value.pointer; }
        else {
            o->bytes=length==HH?1:length==H?2:length==LL?8:4;
            bool sign=conversion=='d' || conversion=='i';
            pointers[count]=o->bytes==1?(sign?(void *)&o->value.i8:(void *)&o->value.u8):
                o->bytes==2?(sign?(void *)&o->value.i16:(void *)&o->value.u16):
                o->bytes==8?(sign?(void *)&o->value.i64:(void *)&o->value.u64):
                sign?(void *)&o->value.i32:(void *)&o->value.u32;
        }
        ++count;
    }
    {
        int result=sscanf(input,normalized.bytes?normalized.bytes:"",
            pointers[0],pointers[1],pointers[2],pointers[3],pointers[4],pointers[5],
            pointers[6],pointers[7],pointers[8],pointers[9],pointers[10],pointers[11],
            pointers[12],pointers[13],pointers[14],pointers[15],pointers[16],pointers[17],
            pointers[18],pointers[19],pointers[20],pointers[21],pointers[22],pointers[23]);
        int error=errno;
        for (unsigned i=0;i<count;++i) {
            struct scan_output *o=&outputs[i];unsigned bytes=o->bytes;
            if (o->conversion=='c') {
                /* Input strings contain no embedded NUL. Zeroed scratch
                   therefore measures even an uncounted partial character
                   write, without guessing from the assignment result. */
                bytes=(unsigned)strnlen(o->string,o->limit);
            } else if (result<0 || i>=(unsigned)result) continue;
            else if (o->string) bytes=(unsigned)strlen(o->string)+1;
            if (!bytes) continue;
            if (o->conversion=='p') {
                if ((uintptr_t)o->value.pointer>UINT32_MAX) goto rejected;
                o->value.u32=(uint32_t)(uintptr_t)o->value.pointer;pointers[i]=&o->value.u32;
            }
            void *destination=sr_hle_guest(frame,o->guest,bytes,true);
            if (!destination) { sr_hle_fail(frame,SR_TRAP_WINDOW_RANGE);goto cleanup; }
            memcpy(destination,pointers[i],bytes);
        }
        sr_hle_finish(frame,(uint32_t)result);sr_hle_sync_errno(frame,error);errno=error;
        goto cleanup;
    }
rejected:
    sr_hle_fail(frame,SR_TRAP_IMPORT_UNIMPLEMENTED);
cleanup:
    for (unsigned i=0;i<MAX_OUTPUTS;++i) free(outputs[i].string);
    free(normalized.bytes);
}

void sr_hle_sscanf(struct sr_hle_frame *frame) {
    if (sr_rt_marshal_scan_string != NULL) sr_rt_marshal_scan_string(frame);
    else sr_hle_scan_call(frame);
}
