#!/bin/sh
# Builds libflagbooster.so (sr_variants.h) from a generated patch table
# (tools/sr_feature_variants.py) and audits it.
# usage: build-android.sh NDK_ROOT OUTPUT_DIR TABLE_C
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: build-android.sh NDK_ROOT OUTPUT_DIR TABLE_C" >&2
    exit 64
fi
here=$(cd "$(dirname "$0")" && pwd)
toolchain=$1/toolchains/llvm/prebuilt/linux-aarch64/bin
output=$2
mkdir -p "$output"
library=$output/libflagbooster.so
fail() { echo "SR_FLAGBOOSTER_AUDIT: $*" >&2; exit 1; }

# Data only: the variant words are table data; the library runs no FlagM code.
"$toolchain/aarch64-linux-android24-clang" -std=c11 -O2 -fPIC -fvisibility=hidden \
    -Wall -Wextra -Werror -I"$here/../sr_runtime" \
    -shared -fuse-ld=lld -Wl,-soname,libflagbooster.so -Wl,--no-undefined \
    -Wl,-z,relro -Wl,-z,now -Wl,-z,max-page-size=16384 -Wl,--build-id=none \
    "$3" -o "$library"

needed=$("$toolchain/llvm-readelf" -dW "$library" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
for name in $needed; do
    case "$name" in libc.so|libdl.so) ;; *) fail "unexpected dependency $name" ;; esac
done
exports=$("$toolchain/llvm-nm" -D --defined-only --format=posix "$library" | awk '{print $1}' | sort | tr '\n' ' ')
[ "$exports" = "sr_fv_abi sr_fv_table " ] || fail "unexpected exports: $exports"
echo "libflagbooster PASS: data-only exports=2"
