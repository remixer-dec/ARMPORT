#include "sr_e2_payload_capture.h"
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) return 1;
    const uint8_t ledger[32] = {0};
    struct sr_e2_payload_capture capture;
    if (!sr_e2_payload_open(&capture, argv[1], ledger)) return 2;
    const char *mode = argv[2];
    if (!strcmp(mode, "limit")) {
        if (sr_e2_payload_append(&capture, 1, 0, 0, "test", 32u * 1024u * 1024u + 1u) ||
            !capture.failed || sr_e2_payload_finish(&capture)) return 3;
    } else {
        if (!sr_e2_payload_append(&capture, 1, 0, 0, "test", 4)) return 4;
        if (strcmp(mode, "prefix") && !sr_e2_payload_finish(&capture)) return 5;
        if (capture.finished && sr_e2_payload_append(&capture, 1, 1, 0, "", 0)) return 6;
    }
    close(capture.fd);
    puts("native-payload PASS");
    return 0;
}
