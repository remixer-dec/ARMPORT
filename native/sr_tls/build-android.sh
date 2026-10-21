#!/bin/sh
# Builds libthreadbooster.so (sr_tls29.h) for ARM64 Android 10+ and audits it.
# usage: build-android.sh NDK_ROOT OUTPUT_DIR [--bench]
# --bench also builds sr_tls_bench, an API 24 executable for the device:
#   LD_LIBRARY_PATH=. ./sr_tls_bench   (next to libthreadbooster.so)
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: build-android.sh NDK_ROOT OUTPUT_DIR [--bench]" >&2
    exit 64
fi
here=$(cd "$(dirname "$0")" && pwd)
toolchain=$1/toolchains/llvm/prebuilt/linux-aarch64/bin
output=$2
mkdir -p "$output"
library=$output/libthreadbooster.so
fail() { echo "SR_TLS29_AUDIT: $*" >&2; exit 1; }

"$toolchain/aarch64-linux-android29-clang" -std=c11 -O2 -fPIC -fvisibility=hidden \
    -fno-emulated-tls -Wall -Wextra -Werror -I"$here/../sr_runtime" \
    -shared -fuse-ld=lld -Wl,-soname,libthreadbooster.so -Wl,--no-undefined \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    "$here/sr_tls29.c" -o "$library"

# Native TLS segment, dynamic (TLSDESC) access only: Android rejects
# initial-exec TLS in a dlopened library.
"$toolchain/llvm-readelf" -lW "$library" | grep -q '^ *TLS ' || fail 'no TLS segment'
relocations=$("$toolchain/llvm-readelf" -rW "$library")
echo "$relocations" | grep -q 'R_AARCH64_TLSDESC' || fail 'no TLSDESC relocation'
if echo "$relocations" | grep 'R_AARCH64_TLS' | grep -qv 'R_AARCH64_TLSDESC'; then
    fail 'static TLS relocation'
fi
needed=$("$toolchain/llvm-readelf" -dW "$library" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
for name in $needed; do
    case "$name" in libc.so|libdl.so|libm.so) ;; *) fail "unexpected dependency $name" ;; esac
done
exports=$("$toolchain/llvm-nm" -D --defined-only --format=posix "$library" | awk '{print $1}' | sort | tr '\n' ' ')
[ "$exports" = "sr_tls29_abi sr_tls29_slots " ] || fail "unexpected exports: $exports"

if [ "${3:-}" = --bench ]; then
    "$toolchain/aarch64-linux-android24-clang" -std=c11 -O2 -fPIE -pie -fuse-ld=lld \
        -Wall -Wextra -Werror -I"$here/../sr_runtime" \
        "$here/sr_tls_bench.c" -o "$output/sr_tls_bench"
fi
echo "libthreadbooster PASS: tls=native access=dynamic exports=2"
