#!/bin/sh
# One shared API binding, tested against real FILE and EGL effects.
set -eu
test "$#" -eq 3 || { echo 'usage: build-api-android.sh SOURCES NDK NEW_OUTPUT'; exit 2; }
sources=$1
ndk=$2
output=$3
cc=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/aarch64-linux-android24-clang
test -x "$cc"
test ! -e "$output"
mkdir -p "$output"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -pthread -fuse-ld=lld \
    -DSR_E2_TRACE_REQUIRED -DSR_E2_REAL_EGL -I "$sources" \
    "$sources/sr_e2_trace.c" "$sources/sr_e2_cursor.c" "$sources/sr_e2_recorder.c" \
    "$sources/sr_e1_observe.c" "$sources/sr_e2_payload_capture.c" \
    "$sources/sr_e2_api_bytes.c" "$sources/sr_e2_memory_effects.c" "$sources/sr_e2_file_effects.c" \
    "$sources/sr_e2_api.c" "$sources/sr_e2_api_effects.c" "$sources/api_binding_tests.c" \
    -lEGL -landroid -lm -o "$output/native-shared-api"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -pthread -fuse-ld=lld \
    -DSR_E2_TRACE_REQUIRED -I "$sources" \
    "$sources/sr_e2_trace.c" "$sources/sr_e2_cursor.c" "$sources/sr_e2_recorder.c" \
    "$sources/sr_e1_observe.c" "$sources/sr_e2_payload_capture.c" \
    "$sources/sr_e2_api_bytes.c" "$sources/sr_e2_memory_effects.c" "$sources/sr_e2_file_effects.c" \
    "$sources/sr_e2_api.c" "$sources/api_live_tests.c" -o "$output/native-live-api"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fuse-ld=lld -I "$sources" \
    "$sources/sr_e1_observe.c" "$sources/e1_observe_tests.c" -o "$output/native-observe"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -pthread -fuse-ld=lld \
    -DSR_E2_TRACE_REQUIRED -I "$sources" \
    "$sources/sr_e2_trace.c" "$sources/sr_e2_variadic.c" "$sources/sr_e2_cursor.c" "$sources/sr_e2_recorder.c" \
    "$sources/sr_e1_observe.c" "$sources/sr_e2_payload_capture.c" \
    "$sources/sr_e2_api_bytes.c" "$sources/sr_e2_memory_effects.c" "$sources/sr_e2_file_effects.c" \
    "$sources/sr_e2_api.c" "$sources/e2_variadic_tests.c" -o "$output/native-variadic"
"$cc" -std=c11 -O2 -Wall -Wextra -Werror -fuse-ld=lld -I "$sources" \
    "$sources/sr_e1_observe.c" "$sources/e1_variadic_tests.c" -o "$output/native-variadic-layout"
"$cc" -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -Werror -fno-builtin -pthread -fuse-ld=lld -I "$sources" \
    "$sources/sr_hle_core.c" "$sources/sr_hle_format.c" "$sources/sr_hle_thread.c" \
    "$sources/sr_hle_width.c" "$sources/sr_hle_syscall.c" "$sources/hle_linux_tests.c" \
    -ldl -llog -o "$output/native-hle"
echo 'shared-api decision=COMPILED binaries=6 api=24 game_replay=NOT_RUN'
