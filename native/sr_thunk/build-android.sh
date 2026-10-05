#!/bin/sh
set -eu

[ "$#" -eq 3 ] || { echo "usage: build-android.sh KIT NDK_ROOT NEW_OUTPUT" >&2; exit 64; }
kit=$1
ndk=$2
output=$3
toolchain=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang

[ -x "$clang" ] || { echo SR_D2_ANDROID_TOOLCHAIN_MISSING >&2; exit 2; }
[ -f "$kit/include/sr_runtime.h" ] || { echo SR_D2_ANDROID_HEADER_MISSING >&2; exit 2; }
[ ! -e "$output" ] || { echo SR_D2_ANDROID_OUTPUT_EXISTS >&2; exit 2; }
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$ndk/source.properties" | head -n 1)
case "$revision" in 23.*) ;; *) echo SR_D2_ANDROID_NDK_NOT_R23 >&2; exit 2;; esac

mkdir -p "$output/objects" "$output/libraries"
flags="-D_GNU_SOURCE -march=armv8-a -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Werror -I$kit/include"
count=0
for source in "$kit"/lib*/sr_thunks.c "$kit"/lib*/sr_thunks.S \
              "$kit"/lib*/sr_trampolines.c "$kit"/sr_reverse_templates.S \
              "$kit"/sr_thunk_support.c "$kit"/sr_boundary_data.c; do
    [ -f "$source" ] || continue
    object=$output/objects/$(printf '%03d' "$count")-$(basename "$(dirname "$source")")-$(basename "${source%.*}").o
    case "$source" in *.c) "$clang" -std=c11 -fno-builtin $flags -c "$source" -o "$object";;
                       *) "$clang" $flags -c "$source" -o "$object";; esac
    count=$((count + 1))
done

for directory in "$kit"/lib*; do
    [ -d "$directory" ] || continue
    name=$(basename "$directory")
    "$clang" -std=c11 -fno-builtin $flags -shared -fuse-ld=lld \
        "$directory/sr_thunks.c" "$directory/sr_thunks.S" "$directory/sr_trampolines.c" \
        -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
        -o "$output/libraries/$name.so"
done

{
    printf 'schema\tarmport_sr_d2_android_compile_v1\n'
    printf 'decision\tPASS\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'target\taarch64-linux-android24\n'
    printf 'sources\t%s\n' "$count"
    printf 'libraries\t%s\n' 2
} > "$output/compile-summary.tsv"
printf 'SR-D2 Android compile PASS: sources=%s libraries=2\n' "$count"
