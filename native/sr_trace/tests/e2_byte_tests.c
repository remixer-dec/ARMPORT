#define _GNU_SOURCE 1
#include "sr_e2_api_bytes.h"
#include "sr_e2_reference.h"
#include "sr_trace_digest.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "byte-api-check line=%d op=%u n=%u\n", __LINE__, op, n); return 1; } } while (0)
static uint8_t window[4096];
static int descriptor;
static int readable(uint32_t a, uint32_t n) { return a >= 4 && a <= sizeof(window) && n <= sizeof(window) - a; }
static int file_descriptor(uint32_t guest, void *opaque) { (void)opaque; return guest == 99 ? descriptor : -1; }
static void digest(struct sr_e2_reference_buffer *b, const uint8_t *bytes) {
    struct sr_e1_sha256 hash;
    sr_e1_sha_init(&hash); sr_e1_sha_update(&hash, bytes, b->length); sr_e1_sha_final(&hash, b->digest);
}
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    descriptor = open(argv[1], O_RDWR | O_CREAT | O_EXCL, 0600);
    if (descriptor < 0) return 1;
    unsigned vectors = 0;
    for (unsigned op = SR_E2_API_COPY; op <= SR_E2_API_WRITE; ++op) for (unsigned n = 0; n <= 16; ++n) {
        struct sr_e1_meta capture = {.symbol="any_caller_label", .argument_count=3, .result_words=1,
                                    .argument_word={0,1,2}, .argument_width={1,1,1}};
        unsigned input = op == SR_E2_API_MEMCHR ? 0 : 1;
        if (op != SR_E2_API_SET) capture.buffers[capture.buffer_count++] = (struct sr_e1_buffer_rule){input,1,
            op == SR_E2_API_STRNCPY ? SR_E1_LEN_CSTRING_ARG : SR_E1_LEN_ARG,2,0,1};
        if (op <= SR_E2_API_STRNCPY) capture.buffers[capture.buffer_count++] = (struct sr_e1_buffer_rule){0,2,SR_E1_LEN_ARG,2,0,1};
        unsigned mask = op == SR_E2_API_MEMCHR || op == SR_E2_API_SET ? 6 : op == SR_E2_API_WRITE ? 5 : 4;
        struct sr_e2_cursor_import import = {{0,"any_caller_label",3,1,0},mask,1,0,1};
        struct sr_e2_byte_provider provider = {.operation=op,.capture=&capture,.addresses=sr_rt_trace_address_map_open(64),
                                              .file_descriptor=file_descriptor};
        struct sr_e2_api_binding api = sr_rt_trace_byte_binding(&provider);
        CHECK(api.admit(&import, api.opaque));
        struct sr_e2_cursor_import bad = import; bad.argument_mask ^= 1;
        CHECK(!api.admit(&bad, api.opaque));
        struct sr_e2_memory_view memory = {window,readable};
        memset(window, 0xcc, sizeof(window));
        memcpy(window + 64, "abcabc", 7);
        uint8_t expected[32]; memset(expected, 0, sizeof(expected));
        struct sr_e2_call c = {.meta=&import.meta,.words={256,64,n},.guest_errno=37}, reference=c;
        reference.words[0] = 0x300; reference.words[1] = 0x100;
        reference.result[0] = reference.words[0]; reference.guest_errno = 37;
        if (op == SR_E2_API_SET) { c.words[1] = reference.words[1] = 0x1ff; memset(expected, 0xff, n); }
        else if (op == SR_E2_API_STRNCPY) strncpy((char *)expected, (const char *)window + 64, n);
        else memcpy(expected, window + 64, n);
        if (op == SR_E2_API_MEMCHR) {
            c.words[0] = 64; reference.words[0] = 0x100; c.words[1] = reference.words[1] = 'b';
            const uint8_t *found = memchr(window + 64, 'b', n);
            reference.result[0] = found ? 0x100 + (uint32_t)(found - window - 64) : 0;
        }
        if (op == SR_E2_API_WRITE) { c.words[0] = reference.words[0] = 99; reference.result[0] = n; CHECK(lseek(descriptor, 0, SEEK_SET) == 0); }
        struct sr_e2_reference_buffer buffers[2]; memset(buffers, 0, sizeof(buffers));
        unsigned count = 0;
        if (op != SR_E2_API_SET) {
            unsigned length = op == SR_E2_API_STRNCPY && n > 6 ? 6 : n;
            buffers[count] = (struct sr_e2_reference_buffer){.argument=input,.phase=1,.length=length};
            digest(&buffers[count++], window + 64);
        }
        if (op <= SR_E2_API_STRNCPY) {
            buffers[count] = (struct sr_e2_reference_buffer){.argument=0,.phase=2,.length=n,.bytes=expected};
            digest(&buffers[count++], expected);
        }
        struct sr_e2_reference_payload payload = {count,buffers};
        struct sr_e2_reference_row row = {.call=&reference,.payload=&payload};
        struct sr_e2_adapter_replacement out = {0};
        if (op != SR_E2_API_SET) {
            buffers[0].digest[0] ^= 1;
            CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));
            buffers[0].digest[0] ^= 1;
        }
        memset(&out,0,sizeof(out));
        if (op != SR_E2_API_WRITE) {
            c.guest_errno ^= 1;
            CHECK(!api.prepare(&c,&row,&memory,&out,api.opaque));
            c.guest_errno ^= 1;
        }
        CHECK(api.prepare(&c,&row,&memory,&out,api.opaque));
        for (unsigned i = 0; i < out.write_count; ++i) if (out.writes[i].length)
            memcpy(window + out.writes[i].address,out.writes[i].bytes,out.writes[i].length);
        memcpy(c.result,out.value.result,sizeof(c.result)); c.guest_errno=out.value.guest_errno;
        CHECK(api.complete(&c,&row,&memory,api.opaque));
        if (op <= SR_E2_API_STRNCPY) {
            CHECK(!memcmp(window + 256,expected,n));
            CHECK(c.result[0] == 256);
            if (n) { window[256] ^= 1; CHECK(!api.complete(&c,&row,&memory,api.opaque)); }
        } else if (op == SR_E2_API_MEMCHR) {
            CHECK(c.result[0] == (n > 1 ? 65u : 0u));
            if (n > 4) { reference.result[0] = 0x104; CHECK(!api.complete(&c,&row,&memory,api.opaque)); }
        } else {
            CHECK(lseek(descriptor, 0, SEEK_CUR) == n);
            CHECK(lseek(descriptor, 0, SEEK_SET) == 0);
            uint8_t actual[32]; CHECK(read(descriptor,actual,n) == n); CHECK(!memcmp(actual,window + 64,n));
        }
        CHECK(!sr_rt_trace_address_equal(provider.addresses,op == SR_E2_API_SET ? 0x300 : 0x100,99));
        ++vectors;
    }
    close(descriptor);
    printf("native-byte-api PASS vectors=%u\n",vectors); return 0;
}
