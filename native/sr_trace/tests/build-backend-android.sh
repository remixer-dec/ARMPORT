#!/bin/sh
# Shared recorder/API/context component checks. NOT a game replay gate.
set -eu
test "$#" -eq 3 || { echo 'usage: build-backend-android.sh SOURCES NDK NEW_OUTPUT'; exit 2; }
sources=$1
ndk=$2
output=$3
cc=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/aarch64-linux-android24-clang
test -x "$cc"
test ! -e "$output"
mkdir -p "$output"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -pthread -fuse-ld=lld -DSR_E2_TRACE_REQUIRED \
    -I "$sources" "$sources/sr_e2_trace.c" "$sources/sr_e2_cursor.c" \
    "$sources/sr_e2_recorder.c" "$sources/sr_e2_report.c" "$sources/sr_e1_observe.c" \
    "$sources/sr_e2_payload_capture.c" "$sources/sr_e2_api_bytes.c" \
    "$sources/sr_e2_memory_effects.c" "$sources/sr_e2_file_effects.c" \
    "$sources/e2_recorder_tests.c" -o "$output/native-recorder"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fuse-ld=lld -I "$sources" \
    "$sources/sr_e2_api_bytes.c" "$sources/sr_e2_memory_effects.c" \
    "$sources/sr_e2_file_effects.c" "$sources/sr_e1_observe.c" \
    "$sources/e2_byte_tests.c" -o "$output/native-byte-api"
echo 'sr-e2-backend decision=COMPILED binaries=2 api=24 game_replay=NOT_RUN'
