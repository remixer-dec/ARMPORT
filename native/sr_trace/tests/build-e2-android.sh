#!/bin/sh
# Build a fresh diagnostic kit with the provisioned NDK, never product DSOs.
set -eu
if [ "$#" != 2 ]; then
    echo 'usage: build-e2-android.sh KIT NDK' >&2
    exit 2
fi
kit=$1
ndk=$2
cc="$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/aarch64-linux-android24-clang"
test -x "$cc"
test -x "$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/ld.lld"
test ! -e "$kit/native-e2-correct"
test ! -e "$kit/native-e2-fault"
for kind in correct fault; do
    "$cc" -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -Wall -Wextra -Werror \
        -fno-builtin -fPIE -pie -pthread -fuse-ld=lld -I "$kit" \
        "$kit/sr_e2_trace.c" "$kit/sr_e2_scalar_backend.c" \
        "$kit/e2_device_tests.c" "$kit/e2_linux_enter.S" \
        "$kit/thunk.S" "$kit/arithmetic-$kind.S" \
        -Wl,-z,relro,-z,now,-z,noexecstack -o "$kit/native-e2-$kind"
done
echo 'sr-e2-android decision=COMPILED binaries=2 api=24'
