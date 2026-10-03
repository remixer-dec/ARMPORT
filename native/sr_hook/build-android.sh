#!/bin/sh
# SR-M1: build the reference hook trampoline as a static archive for the
# 64-bit hook library variants (NDK r23, API 24, ARMv8.0).
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: build-android.sh NDK_ROOT NEW_OUTPUT_DIR" >&2
    exit 64
fi
ndk_root=$1
output=$2
toolchain=$ndk_root/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/aarch64-linux-android24-clang
archiver=$toolchain/llvm-ar
revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$ndk_root/source.properties" | head -n 1)
case "$revision" in
    23.*) ;;
    *) echo "SR_HOOK_ANDROID_NDK_NOT_R23" >&2; exit 2 ;;
esac
if [ -e "$output" ]; then
    echo "SR_HOOK_ANDROID_OUTPUT_EXISTS" >&2
    exit 2
fi
mkdir -p "$output/objects"
source_root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
runtime_root=$source_root/../sr_runtime
flags="-D_GNU_SOURCE -march=armv8-a -O2 -fPIC -Wall -Wextra -Werror -I$source_root -I$runtime_root"
"$clang" -std=c11 -pthread $flags -c "$source_root/sr_hook.c" -o "$output/objects/sr_hook.o"
"$clang" $flags -c "$source_root/sr_hook_trampoline.S" -o "$output/objects/sr_hook_trampoline.o"
"$archiver" rcsD "$output/libsr_hook.a" "$output/objects/sr_hook.o" "$output/objects/sr_hook_trampoline.o"
cp "$source_root/sr_hook.h" "$output/sr_hook.h"
{
    printf 'schema\tarmport_sr_hook_android_build_v1\n'
    printf 'ndk_revision\t%s\n' "$revision"
    printf 'clang_version\t%s\n' "$("$clang" --version | sed -n '1p')"
    printf 'target\taarch64-linux-android24\n'
    printf 'archive\tlibsr_hook.a\n'
    printf 'archive_sha256\t%s\n' "$(sha256sum "$output/libsr_hook.a" | cut -d' ' -f1)"
} > "$output/build-record.tsv"
printf 'SR hook Android build complete: objects=2 target=aarch64-linux-android24\n'
