#!/bin/sh
set -eu

[ "$#" -eq 3 ] || { echo "usage: build-device-data-probe.sh SOURCE_ROOT NDK_ROOT NEW_OUTPUT" >&2; exit 64; }
source_root=$1
ndk=$2
output=$3
toolchain=$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin
clang=$toolchain/clang
target=armv7a-linux-androideabi16

[ -x "$clang" ] || { echo SR_D2_PROBE_TOOLCHAIN_MISSING >&2; exit 2; }
[ ! -e "$output" ] || { echo SR_D2_PROBE_OUTPUT_EXISTS >&2; exit 2; }
mkdir -p "$output"

cat > "$output/libc-provider.S" <<'EOF'
    .syntax unified
    .data
    .p2align 2
    .global _ctype_
    .type _ctype_, %object
    .size _ctype_, 4
_ctype_: .word 0
    .global _tolower_tab_
    .type _tolower_tab_, %object
    .size _tolower_tab_, 4
_tolower_tab_: .word 0
    .section .note.GNU-stack,"",%progbits
EOF
"$clang" --target=$target -march=armv7-a -mfloat-abi=softfp -marm -fPIC \
    -c "$output/libc-provider.S" -o "$output/libc-provider.o"
"$clang" --target=$target -shared -nostdlib -fuse-ld=lld -Wl,-soname,libc.so \
    -Wl,--build-id=none -Wl,--hash-style=both "$output/libc-provider.o" \
    -o "$output/libc.so"

"$clang" --target=$target -march=armv7-a -mfloat-abi=softfp -mfpu=vfpv3-d16 -marm \
    -std=c11 -O2 -fPIC -fvisibility=hidden -fno-stack-protector -fno-unwind-tables \
    -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections -Wall -Wextra -Werror \
    -I"$source_root/../sr_guest_support" -c "$source_root/device_data_probe.c" \
    -o "$output/device_data_probe.o"
cat > "$output/exports.map" <<'EOF'
{
  global: __gnu_Unwind_Find_exidx;
  local: *;
};
EOF
"$clang" --target=$target -shared -nostdlib -fuse-ld=lld \
    -Wl,-soname,libsr_guest_support.so -Wl,--version-script="$output/exports.map" \
    -Wl,--no-undefined -Wl,--gc-sections -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack \
    -Wl,--hash-style=both -Wl,--build-id=none -Wl,-z,max-page-size=4096 \
    "$output/device_data_probe.o" "$output/libc.so" -o "$output/libsr_d2_data_probe.so"
printf 'SR-D2 device libc data probe build PASS\n'
