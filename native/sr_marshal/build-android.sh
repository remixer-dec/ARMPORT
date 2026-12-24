#!/bin/sh
set -eu

[ "$#" -eq 5 ] || { echo "usage: build-android.sh KIT HLE_SOURCE MARSHAL_SOURCE NDK_ROOT NEW_OUTPUT" >&2; exit 64; }
kit=$1
hle=$2
marshal=$3
ndk=$4
output=$5
toolchain=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang

[ -x "$clang" ] || { echo SR_D4_ANDROID_TOOLCHAIN_MISSING >&2; exit 2; }
[ -f "$kit/include/sr_runtime.h" ] || { echo SR_D4_ANDROID_HEADER_MISSING >&2; exit 2; }
[ -f "$kit/include/sr_marshal.h" ] || { echo SR_D4_ANDROID_HEADER_MISSING >&2; exit 2; }
[ -f "$hle/sr_hle.h" ] || { echo SR_D4_ANDROID_HLE_SOURCE_MISSING >&2; exit 2; }
[ -f "$marshal/sr_marshal_bridge.c" ] || { echo SR_D4_ANDROID_SOURCE_MISSING >&2; exit 2; }
[ ! -e "$output" ] || { echo SR_D4_ANDROID_OUTPUT_EXISTS >&2; exit 2; }
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$ndk/source.properties" | head -n 1)
case "$revision" in 23.*) ;; *) echo SR_D4_ANDROID_NDK_NOT_R23 >&2; exit 2;; esac

mkdir -p "$output/objects" "$output/libraries"
flags="-D_GNU_SOURCE -march=armv8-a -O2 -fno-builtin -fPIC -fvisibility=hidden -Wall -Wextra -Werror -I$kit/include -I$hle -I$marshal"
count=0
for source in "$kit"/lib*/sr_thunks.c "$kit"/lib*/sr_thunks.S \
              "$kit"/lib*/sr_trampolines.c "$kit"/lib*/sr_marshal_calls.c \
              "$marshal"/*.c; do
    [ -f "$source" ] || continue
    object=$output/objects/$(printf '%03d' "$count")-$(basename "$(dirname "$source")")-$(basename "${source%.*}").o
    case "$source" in *.c) "$clang" -std=c11 $flags -c "$source" -o "$object";;
                       *) "$clang" $flags -c "$source" -o "$object";; esac
    count=$((count + 1))
done

fmod=$kit/libfmodex_so
mbexp=$kit/libMBExpMobile_so
"$clang" -std=c11 $flags -shared -fuse-ld=lld \
    "$fmod/sr_thunks.c" "$fmod/sr_thunks.S" "$fmod/sr_trampolines.c" "$fmod/sr_marshal_calls.c" \
    "$hle/sr_hle_core.c" "$hle/sr_hle_format.c" "$hle/sr_hle_syscall.c" "$hle/sr_hle_thread.c" "$hle/sr_hle_width.c" "$hle/sr_unity_drag.c" "$hle/sr_unity_text.c" "$hle/sr_unity_words.c" "$hle/sr_opensl.c" "$hle/sr_opensl.S" \
    "$marshal/sr_marshal_activity.c" "$marshal/sr_marshal_bridge.c" "$marshal/sr_marshal_handle.c" \
    "$marshal/sr_marshal_jni.c" "$marshal/sr_marshal_wide.c" "$marshal/sr_marshal_file.c" "$marshal/sr_marshal_gl.c" \
    -pthread -ldl -Wl,-soname,libfmodex.so -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    -o "$output/libraries/libfmodex.so"
"$clang" -std=c11 $flags -shared -fuse-ld=lld \
    "$mbexp/sr_thunks.c" "$mbexp/sr_thunks.S" "$mbexp/sr_trampolines.c" "$mbexp/sr_marshal_calls.c" \
    -L"$output/libraries" -Wl,--no-as-needed -l:libfmodex.so \
    -Wl,-soname,libMBExpMobile.so -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    -o "$output/libraries/libMBExpMobile.so"

{
    printf 'schema\tarmport_sr_d4_android_compile_v1\n'
    printf 'decision\tPASS\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'target\taarch64-linux-android24\n'
    printf 'sources\t%s\n' "$count"
    printf 'libraries\t2\n'
} > "$output/compile-summary.tsv"
printf 'SR-D4 Android compile PASS: sources=%s libraries=2\n' "$count"
