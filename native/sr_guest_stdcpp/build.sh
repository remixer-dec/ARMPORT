#!/usr/bin/env bash
# Build retained Bionic ARM32 C++ ABI code as a translated guest dependency.
set -euo pipefail
[ "$#" -eq 2 ] || { echo 'usage: build.sh SOURCE_DIR OUTPUT_DIR' >&2; exit 2; }
SRC="$(cd "$1" && pwd)"
OUT="$2"
NDK="${ANDROID_NDK_ROOT:?set ANDROID_NDK_ROOT to the NDK r23 root}"
TC="$NDK/toolchains/llvm/prebuilt/linux-aarch64"
[ ! -e "$OUT" ] || { echo 'output already exists' >&2; exit 1; }
mkdir -p "$OUT/work"
common=(--target=armv7a-linux-androideabi16 -march=armv7-a -mfloat-abi=softfp
  -mfpu=vfpv3-d16 -marm -fPIC -fno-stack-protector)
for name in __cxa_guard __cxa_pure_virtual; do
  "$TC/bin/clang++" "${common[@]}" -std=c++11 -O2 -fno-exceptions -fno-rtti \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections \
    -fdata-sections -Wall -Wextra -Werror -I"$SRC" \
    -c "$SRC/$name.cpp" -o "$OUT/work/$name.o"
done
# These link-only definitions are discarded; real imports remain undefined.
cat > "$OUT/work/stubs.S" <<'ASM'
.syntax unified
.arm
.text
.macro stub name
.global \name
.type \name, %function
\name:
 bx lr
.size \name, .-\name
.endm
#ifdef STUB_LOG
stub __android_log_write
#else
stub __errno
stub syscall
stub abort
#endif
.section .note.GNU-stack,"",%progbits
ASM
for provider in libc liblog; do
  extra=()
  if [ "$provider" = liblog ]; then extra=(-DSTUB_LOG); fi
  "$TC/bin/clang" "${common[@]}" "${extra[@]}" -shared -nostdlib -fuse-ld=lld \
    -Wl,-soname,"$provider.so" -Wl,--build-id=none \
    "$OUT/work/stubs.S" -o "$OUT/work/$provider.so"
done
cat > "$OUT/exports.map" <<'MAP'
{ global: __cxa_guard_acquire; __cxa_guard_release; __cxa_guard_abort;
          __cxa_pure_virtual; local: *; };
MAP
"$TC/bin/clang++" "${common[@]}" -shared -nostdlib -fuse-ld=lld \
  -Wl,-soname,libstdc++.so -Wl,--version-script="$OUT/exports.map" \
  -Wl,--no-undefined-version,-z,defs,--gc-sections,-z,relro,-z,now,-z,noexecstack \
  -Wl,-z,max-page-size=4096,-z,common-page-size=4096,--hash-style=both,--build-id=none \
  "$OUT/work/__cxa_guard.o" "$OUT/work/__cxa_pure_virtual.o" \
  "$OUT/work/libc.so" "$OUT/work/liblog.so" -o "$OUT/libstdc++.so"
"$TC/bin/clang" --version > "$OUT/toolchain.txt"
rm -r "$OUT/work"
echo 'built Bionic guest C++ ABI dependency (4 exports)'
